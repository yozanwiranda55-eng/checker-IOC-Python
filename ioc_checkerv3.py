#!/usr/bin/env python3
"""Pengecek IOC lokal. Jalankan: python ioc_checker.py  lalu buka http://127.0.0.1:8000"""
import ipaddress, json, re, urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8000

def http(url, headers=None, data=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "ioc-checker", **(headers or {})})
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.load(r)

def classify(raw):
    s = raw.strip().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    if "://" in s:
        s = urllib.parse.urlsplit(s).hostname or ""
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", s):
        return "hash", s.lower()
    try:
        ip = ipaddress.ip_address(s)
        return ("ip" if ip.is_global else "private"), str(ip)
    except ValueError:
        pass
    s = s.lower().rstrip(".")
    if re.fullmatch(r"([a-z0-9_-]+\.)+[a-z][a-z0-9-]+", s):
        return "domain", s
    return "invalid", s

# Tiap fungsi mengembalikan (level, keterangan). level: bad, warn, ok, none
def virustotal(t, v, key):
    path = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[t]
    s = http(f"https://www.virustotal.com/api/v3/{path}/{v}", {"x-apikey": key})["data"]["attributes"]["last_analysis_stats"]
    m, sus = s.get("malicious", 0), s.get("suspicious", 0)
    level = "bad" if m >= 3 else "warn" if m or sus else "ok" if s.get("harmless", 0) + s.get("undetected", 0) else "none"
    return level, f"{m} malicious, {sus} suspicious"

def abuseipdb(t, v, key):
    q = urllib.parse.urlencode({"ipAddress": v, "maxAgeInDays": 90})
    d = http("https://api.abuseipdb.com/api/v2/check?" + q, {"Key": key, "Accept": "application/json"})["data"]
    score = d["abuseConfidenceScore"]
    level = "bad" if score >= 50 else "warn" if score >= 10 else "ok"
    return level, f"skor {score}%, {d['totalReports']} laporan, {d.get('isp') or '-'}"

def otx(t, v, key):
    kind = {"domain": "domain", "hash": "file"}.get(t) or ("IPv6" if ":" in v else "IPv4")
    n = http(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{v}/general", {"X-OTX-API-KEY": key})["pulse_info"]["count"]
    return ("warn" if n else "none"), f"{n} pulse"

def checked(d, empty):
    status = d.get("query_status")
    if status == "ok":
        return True
    if status in empty:
        return False
    raise RuntimeError(status)

def threatfox(t, v, key):
    q = {"query": "search_hash", "hash": v} if t == "hash" else {"query": "search_ioc", "search_term": v}
    d = http("https://threatfox-api.abuse.ch/api/v1/", {"Auth-Key": key}, json.dumps(q).encode())
    if not checked(d, ("no_result",)):
        return "none", "tidak ada"
    hits = [x for x in d["data"] if t == "hash" or x["ioc"] == v or x["ioc"].startswith(v + ":")]
    if not hits:
        return "none", "tidak ada"
    return "bad", f"{hits[0].get('malware_printable')}, keyakinan {hits[0].get('confidence_level')}%"

def urlhaus(t, v, key):
    if t == "hash":
        if len(v) == 40:
            return "none", "SHA1 tidak didukung"
        ep, body = "payload", {("md5_hash" if len(v) == 32 else "sha256_hash"): v}
    else:
        ep, body = "host", {"host": v}
    d = http(f"https://urlhaus-api.abuse.ch/v1/{ep}/", {"Auth-Key": key}, urllib.parse.urlencode(body).encode())
    if not checked(d, ("no_results",)):
        return "none", "tidak ada"
    return "bad", f"terdaftar, {d.get('url_count', len(d.get('urls') or []))} URL malware"

def bazaar(t, v, key):
    d = http("https://mb-api.abuse.ch/api/v1/", {"Auth-Key": key}, urllib.parse.urlencode({"query": "get_info", "hash": v}).encode())
    if not checked(d, ("hash_not_found",)):
        return "none", "tidak ada"
    return "bad", f"sampel malware: {d['data'][0].get('signature') or 'tanpa nama'}"

SOURCES = [  # nama, fungsi, nama kunci, tipe yang didukung
    ("VirusTotal", virustotal, "vt", ("ip", "domain", "hash")),
    ("AbuseIPDB", abuseipdb, "abuse", ("ip",)),
    ("OTX", otx, "otx", ("ip", "domain", "hash")),
    ("ThreatFox", threatfox, "abusech", ("ip", "domain", "hash")),
    ("URLhaus", urlhaus, "abusech", ("ip", "domain", "hash")),
    ("MalwareBazaar", bazaar, "abusech", ("hash",)),
]

def check(raw, keys, use):
    t, v = classify(raw)
    out = {"ioc": v, "type": t, "sources": {}}
    if t in ("private", "invalid"):
        out["verdict"] = "DILEWATI"
        return out
    levels = []
    for name, fn, k, types in SOURCES:
        if name not in use or t not in types or not keys.get(k):
            continue
        try:
            level, info = fn(t, v, keys[k].strip())
        except urllib.error.HTTPError as e:
            if e.code == 404 and name in ("VirusTotal", "OTX"):
                level, info = "none", "tidak ada data"
            else:
                why = {401: "API key salah", 403: "akses ditolak", 429: "kuota habis"}.get(e.code, "gagal")
                level, info = "error", f"{why} (HTTP {e.code})"
        except Exception as e:
            level, info = "error", f"gagal: {e}"
        levels.append(level)
        out["sources"][name] = [level, info]
    out["verdict"] = ("BERBAHAYA" if "bad" in levels else "MENCURIGAKAN" if "warn" in levels
                      else "TIDAK LENGKAP" if "error" in levels
                      else "TIDAK TERDETEKSI" if "ok" in levels else "TIDAK ADA DATA")
    return out

PAGE = r"""<!doctype html><html lang="id"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Pengecek IOC</title>
<style>
:root{--bg:#eef2f3;--fg:#14262e;--card:#fff;--line:#b9c8ce;--act:#0b6477;color-scheme:light dark}
@media(prefers-color-scheme:dark){:root{--bg:#101b20;--fg:#e3eef1;--card:#18272e;--line:#385059;--act:#2a8fa5}}
body{font:15px/1.5 "Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:1100px;margin:auto;padding:24px}
input,textarea{box-sizing:border-box;width:100%;padding:8px;background:var(--card);color:var(--fg);border:1px solid var(--line);font:inherit}
textarea{font-family:Consolas,monospace;height:180px}
.keys{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:16px}
button{padding:9px 18px;margin:12px 8px 12px 0;background:var(--act);color:#fff;border:0;cursor:pointer}
button:disabled{opacity:.5}
fieldset{border:1px solid var(--line);margin:0 0 16px}fieldset label{display:inline-block;margin-right:16px}fieldset input{width:auto;margin-right:6px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;background:var(--card)}
th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
.BERBAHAYA{background:#b3261e;color:#fff}.MENCURIGAKAN{background:#f2b134;color:#14262e}
</style>
<h1>Pengecek IOC</h1>
<div class="keys">
<label>VirusTotal API key<input type="password" id="vt"></label>
<label>AbuseIPDB API key<input type="password" id="abuse"></label>
<label>abuse.ch Auth-Key<input type="password" id="abusech"></label>
<label>AlienVault OTX key<input type="password" id="otx"></label>
</div>
<fieldset id="tools"><legend>Platform yang dipakai</legend></fieldset>
<label>Daftar IOC, satu per baris<textarea id="list" placeholder="contoh.com&#10;8.8.8.8&#10;44d88612fea8a8f36de82e1278abb02f"></textarea></label>
<input type="file" id="file" accept=".txt,.csv" aria-label="Muat dari file">
<label>Jeda setelah cek VirusTotal (detik)<input type="number" id="delay" value="16" min="0"></label>
<button id="run">Cek IOC</button><button id="stop">Berhenti</button><button id="csv">Unduh CSV</button>
<p id="status" role="status"></p>
<div class="wrap"><table><thead><tr id="head"></tr></thead><tbody id="rows"></tbody></table></div>
<script>
const $=id=>document.getElementById(id), names=["VirusTotal","AbuseIPDB","OTX","ThreatFox","URLhaus","MalwareBazaar"];
let used=[], cols=[], results=[], stop=false;
const cell=(tr,text,tag="td")=>{const c=document.createElement(tag);c.textContent=text;tr.append(c);return c};
names.forEach(n=>{const l=document.createElement("label"),c=document.createElement("input");c.type="checkbox";c.value=n;c.checked=n=="VirusTotal"||n=="AbuseIPDB";l.append(c,n);$("tools").append(l)});
const row=r=>[r.ioc,r.type,r.verdict,...used.map(n=>r.sources[n]?r.sources[n][1]:"-")];
$("file").onchange=async e=>{if(e.target.files[0])$("list").value=await e.target.files[0].text()};
$("stop").onclick=()=>stop=true;
$("run").onclick=async()=>{
  const items=[...new Set($("list").value.split(/[\n,;]+/).map(s=>s.trim()).filter(Boolean))];
  const keys={};["vt","abuse","abusech","otx"].forEach(k=>keys[k]=$(k).value.trim());
  if(!items.length||!Object.values(keys).some(Boolean)){$("status").textContent="Isi daftar IOC dan minimal satu API key.";return}
  const picked=[...$("tools").querySelectorAll("input:checked")].map(c=>c.value);
  if(!picked.length){$("status").textContent="Centang minimal satu platform.";return}
  used=picked;cols=["IOC","Tipe","Verdict",...used];$("head").textContent="";cols.forEach(c=>cell($("head"),c,"th"));
  results=[];stop=false;$("rows").textContent="";$("run").disabled=true;
  const vt=used.includes("VirusTotal"); let next=0, done=0;
  const trs=items.map(()=>$("rows").appendChild(document.createElement("tr")));
  const worker=async()=>{
    while(next<items.length&&!stop){
      const i=next++;
      try{
        const res=await fetch("/check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({ioc:items[i],keys,use:used})});
        if(!res.ok)throw new Error(res.status);
        const r=await res.json();results[i]=r;
        row(r).forEach((v,j)=>{const c=cell(trs[i],v);if(j==2)c.className=v});
        $("status").textContent=`Sudah dicek ${++done} dari ${items.length}`;
        if(vt&&r.sources.VirusTotal&&next<items.length)await new Promise(f=>setTimeout(f,$("delay").value*1000));
      }catch(e){$("status").textContent="Server lokal tidak merespons. Pastikan skrip masih berjalan.";stop=true}
    }
  };
  await Promise.all(Array.from({length:vt?1:6},worker));
  if(!stop)$("status").textContent=`Selesai, ${done} IOC dicek.`;
  $("run").disabled=false;
};
$("csv").onclick=()=>{
  const q=v=>'"'+String(v).replace(/^[=+\-@]/,"'$&").replace(/"/g,'""')+'"';
  const text=[cols,...results.filter(Boolean).map(row)].map(r=>r.map(q).join(",")).join("\r\n");
  const a=document.createElement("a");a.href=URL.createObjectURL(new Blob(["\ufeff"+text],{type:"text/csv"}));a.download="hasil_ioc.csv";a.click();
};
</script></html>"""

class Handler(BaseHTTPRequestHandler):
    def send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())

    def local(self):  # tolak permintaan dengan Host asing
        return self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def do_GET(self):
        if self.local() and self.path == "/":
            self.send(200, PAGE, "text/html")
        else:
            self.send(404, "", "text/plain")

    def do_POST(self):
        if not (self.local() and self.path == "/check" and self.headers.get("Content-Type") == "application/json"):
            return self.send(403, "", "text/plain")
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.send(200, json.dumps(check(body["ioc"], body["keys"], body["use"])), "application/json")

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    print(f"Buka http://127.0.0.1:{PORT}  (Ctrl+C untuk berhenti)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()

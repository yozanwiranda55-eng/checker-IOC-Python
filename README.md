<img width="641" height="204" alt="image" src="https://github.com/user-attachments/assets/046d831d-bb54-433d-ac79-584196a01aba" /># checker-IOC-Python
Cara pakai (cukup Python 3, tanpa pip install):

Jalankan python ioc_checker.py.
Buka http://127.0.0.1:8000 di browser.
Isi API key, tempel daftar IOC atau muat file TXT/CSV (satu IOC per baris, tanpa kolom lain), lalu klik Cek IOC. Hasilnya bisa diunduh sebagai CSV.

**Hal yang perlu diperhatikan**

API gratis VirusTotal dibatasi sekitar 4 permintaan per menit dan 500 per hari, serta tidak untuk penggunaan komersial. Karena itu jeda bawaannya 16 detik. Untuk keperluan kantor, gunakan lisensi berbayar.
"TIDAK TERDETEKSI" bukan berarti pasti aman. IOC baru sering belum tercatat.
Ambang verdict (misalnya minimal 3 engine VirusTotal atau skor AbuseIPDB 50%) adalah pilihan awal saya. Sesuaikan dengan kebijakan Anda, dan verifikasi manual sebelum memblokir.
IOC yang Anda cek dikirim ke pihak ketiga, jadi hindari memasukkan domain internal. IP privat otomatis dilewati.

<img width="336" height="113" alt="image" src="https://github.com/user-attachments/assets/8573398e-02ce-4327-b2ba-6e1e33aec3ae" />

Jika ada kendala

python is not recognized: coba py ioc_checker.py, atau pasang ulang Python dengan opsi PATH dicentang.
HTTP 401: API key salah.
HTTP 429: kuota habis atau terlalu cepat. Perbesar jeda atau tunggu.

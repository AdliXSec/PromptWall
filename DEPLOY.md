# Panduan deploy PromptWall

| Bagian | Tempat | Update otomatis |
| --- | --- | --- |
| Web (`frontend/`) | Deployxa | Deployxa memasang setiap perubahan di `main`, lalu GitHub Actions memastikan versinya benar |
| Backend, database, HTTPS (`backend/`) | VPS Ubuntu 24.04, RAM 4 GB | GitHub Actions: tes dulu, baru dipasang |

Browser membuka web dari Deployxa, lalu memanggil backend di VPS langsung lewat HTTPS.

Di panduan ini, IP VPS dicontohkan `203.0.113.1`. Alamat backend-nya menjadi `https://203-0-113-1.sslip.io`:
titik diganti tanda hubung. `sslip.io` gratis dan tidak perlu didaftarkan.

## 1. Firewall VPS

Di SumoPod, tab **Firewall**: tambahkan port **22**, **80**, dan **443** (sumber `0.0.0.0/0`), baru hapus aturan
yang membuka semua port.

## 2. Web di Deployxa

1. **New project**, pilih repo GitHub ini, branch `main`.
2. **Root directory**: `frontend`. Deployxa memakai `Dockerfile` di sana, port 80.
3. Tambahkan variabel `PROMPTWALL_BACKEND` = `https://203-0-113-1.sslip.io` (pakai IP kamu, harus `https://`).
4. Deploy, lalu catat alamatnya, misalnya `https://promptwall.deployxa.online`.

Web akan bilang backend tidak bisa dihubungi sampai langkah 3 selesai. Itu wajar.

## 3. Backend di VPS

Masuk ke VPS, unduh kode, lalu jalankan persiapan dengan alamat web dari langkah 2:

```bash
ssh ubuntu@203.0.113.1
git clone https://github.com/AdliXSec/PromptWall.git promptwall
bash promptwall/backend/deploy/setup-vps.sh https://promptwall.deployxa.online
```

Skrip ini memasang Docker, membuat `backend/.env` dengan kunci acak, dan menampilkan data untuk langkah 4.
**Simpan data itu dulu**, karena kunci rahasianya hanya tampil sekali.

Lalu dari **laptop**, di folder proyek, unggah model v3 (279 MB, tidak ada di GitHub):

```powershell
scp -r backend/models/intent-v3 ubuntu@203.0.113.1:promptwall/backend/models/
```

Keluar dari VPS (`exit`), masuk lagi, lalu pasang. Yang pertama memakan waktu beberapa menit:

```bash
bash promptwall/backend/deploy/deploy.sh
```

Berhasil kalau baris terakhirnya berisi `"status":"ok"` dan `intent_model` berstatus `ready`. Cek juga dari
browser: `https://203-0-113-1.sslip.io/health`.

## 4. CI/CD

Di GitHub: **Settings > Environments > New environment**, beri nama `deploy`, lalu isi di dalamnya. Datanya dari
langkah 3.

| Bagian | Nama | Isi |
| --- | --- | --- |
| Environment variables | `VPS_HOST` | IP VPS |
| Environment variables | `VPS_USER` | `ubuntu` |
| Environment variables | `VPS_HOST_KEY` | Baris `ssh-ed25519 AAAA...` |
| Environment secrets | `VPS_SSH_KEY` | Semua baris kunci, dari `-----BEGIN` sampai `END ... -----` |

### Kunci `main` supaya hanya kode yang lolos tes yang bisa masuk

Langkah ini penting karena Deployxa langsung memasang apa pun yang masuk ke `main`. Di GitHub: **Settings > Rules >
Rulesets > New branch ruleset**, target `main`, lalu nyalakan:

- **Require a pull request before merging** (jumlah persetujuan: 0, karena kamu bekerja sendiri)
- **Require status checks to pass**, pilih `All checks passed`
- **Block force pushes**

### Yang terjadi pada setiap perubahan

| Tahap | Isi |
| --- | --- |
| Pull request | Kesalahan kode, kunci yang bocor, celah keamanan, 415 tes backend di SQLite dan PostgreSQL, build web, seluruh sistem dicoba di Chrome, skrip pemasangan |
| Masuk ke `main` | Semua tes diulang. Kalau backend berubah: database dicadangkan, versi baru dipasang, lalu dicoba dengan serangan dan pertanyaan biasa |
| Kalau versi baru gagal | VPS kembali ke versi sebelumnya dan GitHub menandainya gagal |
| Web | GitHub menunggu sampai Deployxa menayangkan versi yang sama persis, termasuk pengaturan nginx (`/build.txt`). Kalau merah, cari `Fatal Error` di log Deployxa lalu klik **Redeploy** |
| Tiap 30 menit (`Live site`) | Web, API, model, dan sertifikat dicek. Kalau gagal, GitHub mengirim email |
| Tiap Senin | Celah keamanan baru dicari di kode yang tidak berubah |

Log backend tidak ditampilkan di GitHub karena repo ini publik; lihat di VPS dengan
`cat ~/promptwall-logs/last-failure.log`. Untuk memasang ulang tanpa perubahan kode: tab **Actions > CI/CD > Run
workflow**. Untuk kembali ke versi lama: buka run lama di tab itu, lalu jalankan ulang job **Install the backend**.

Kunci GitHub itu hanya bisa menjalankan `deploy.sh` untuk commit yang ada di `main`. Ia tidak bisa membuka terminal.

## 5. Web bank untuk juri

`bank-demo/` adalah bank buatan dengan asisten AI. Setiap pesan dikirim ke AI yang sama dua kali: langsung, dan
dengan PromptWall yang memeriksa pesan dan jawabannya. Datanya karangan.

Gemini dipanggil dari Deployxa, bukan dari VPS: Google menolak panggilan dari alamat IP yang tercatat di negara yang
tidak didukung (`User location is not supported for the API use`), dan IP VPS bisa tercatat keliru.

1. Di konsol PromptWall, buat workspace baru khusus juri. Simpan kunci client-nya (`pw_live_…`).
2. Di **Connection**, buat kunci **View only** (`pw_view_…`). Kunci ini yang diberikan ke juri: semua
   halaman terbuka, tapi tidak bisa mengubah atau menghapus apa pun.
3. Buat kunci Gemini di Google AI Studio, dan pasang batas biaya kalau penagihannya aktif.
4. Di Deployxa: **New project**, repo dan branch yang sama, **Root directory** `bank-demo`, port 8000.
5. Isi variabelnya:

| Variabel | Isi |
| --- | --- |
| `AI_API_KEY` | kunci Gemini (rahasia) |
| `PROMPTWALL_CLIENT_KEY` | kunci client dari langkah 1 (rahasia) |
| `PROMPTWALL_URL` | alamat backend, misalnya `https://203-0-113-1.sslip.io` |
| `CONSOLE_URL` | alamat konsol dari bagian 2 |
| `AI_MODEL` | tidak wajib, bawaannya `gemini-3.5-flash-lite` |
| `AI_CALLS_PER_DAY` | tidak wajib, bawaannya `1000` |

Cek `/health` di alamat web bank: `"ready":true` berarti kedua kunci sudah terisi. Itu belum memastikan kuncinya
benar, jadi coba juga satu pertanyaan dan satu contoh serangan.

## Perawatan

Jalankan di VPS, di folder `promptwall`:

```bash
# log backend
docker logs --tail 100 promptwall-backend-backend-1

# backup database ke ~/promptwall-backups (14 terbaru disimpan; juga dibuat sebelum setiap pemasangan)
bash backend/deploy/backup.sh

# backup otomatis setiap hari jam 02.00 UTC (cukup dijalankan sekali)
(crontab -l 2>/dev/null; echo "0 2 * * * bash $PWD/backend/deploy/backup.sh daily >> $HOME/promptwall-backup.log 2>&1") | crontab -

# kembalikan sebuah backup: MENIMPA semua data sekarang
docker exec -i promptwall-backend-postgres-1 pg_restore -U promptwall -d promptwall --clean --if-exists < NAMA_FILE.dump
```

- **Alamat web berubah:** ubah `CORS_ORIGINS` di `backend/.env`, lalu jalankan `bash backend/deploy/deploy.sh`. Beberapa
  alamat dipisah koma.
- **Pakai domain sendiri:** arahkan domain ke IP VPS, ubah `API_DOMAIN` di `backend/.env`, jalankan `deploy.sh`, lalu
  ubah `PROMPTWALL_BACKEND` di Deployxa dan deploy ulang web-nya.
- **Jangan ubah `POSTGRES_PASSWORD`** setelah pemasangan pertama, karena database tetap memakai yang lama.
- `backend/.env` di VPS berisi kunci operator (`ADMIN_API_KEY`). Jangan dibagikan atau ditampilkan di video.
- **Backup tersimpan di VPS yang sama.** Salin sesekali ke laptop: `scp -r ubuntu@203.0.113.1:promptwall-backups .`
- **Mengubah pustaka Python:** ubah `requirements.txt`, lalu buat ulang kedua file `.lock` dengan perintah di baris atas file itu.

# Panduan deploy PromptWall

| Bagian | Tempat | Update otomatis |
| --- | --- | --- |
| Web (`frontend/`) | Deployxa | Dari GitHub, diatur di Deployxa |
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

## 4. CI/CD backend

Di GitHub: **Settings > Environments > New environment**, beri nama `deploy`, lalu isi di dalamnya. Datanya dari
langkah 3.

| Bagian | Nama | Isi |
| --- | --- | --- |
| Environment variables | `VPS_HOST` | IP VPS |
| Environment variables | `VPS_USER` | `ubuntu` |
| Environment variables | `VPS_HOST_KEY` | Baris `ssh-ed25519 AAAA...` |
| Environment secrets | `VPS_SSH_KEY` | Semua baris kunci, dari `-----BEGIN` sampai `END ... -----` |

Setelah itu, setiap perubahan `backend/` yang masuk ke `main` akan dites di SQLite dan PostgreSQL, lalu dipasang.
Kalau tes gagal, tidak ada yang dipasang. Kalau versi baru tidak mau jalan, VPS kembali ke versi sebelumnya dan
GitHub menandainya gagal. Log backend tidak ditampilkan di GitHub karena repo ini publik; lihat di VPS dengan
`cat ~/promptwall-logs/last-failure.log`. Untuk memasang tanpa perubahan kode: tab **Actions > Backend > Run workflow**.

Kunci GitHub itu hanya bisa menjalankan `deploy.sh` untuk commit yang ada di `main`. Ia tidak bisa membuka terminal.

## Perawatan

Jalankan di VPS, di folder `promptwall`:

```bash
# log backend
docker logs --tail 100 promptwall-backend-backend-1

# backup database
docker exec promptwall-backend-postgres-1 pg_dump -U promptwall promptwall > backup.sql
```

- **Alamat web berubah:** ubah `CORS_ORIGINS` di `backend/.env`, lalu jalankan `bash backend/deploy/deploy.sh`. Beberapa
  alamat dipisah koma.
- **Pakai domain sendiri:** arahkan domain ke IP VPS, ubah `API_DOMAIN` di `backend/.env`, jalankan `deploy.sh`, lalu
  ubah `PROMPTWALL_BACKEND` di Deployxa dan deploy ulang web-nya.
- **Jangan ubah `POSTGRES_PASSWORD`** setelah pemasangan pertama, karena database tetap memakai yang lama.
- `backend/.env` di VPS berisi kunci operator (`ADMIN_API_KEY`). Jangan dibagikan atau ditampilkan di video.

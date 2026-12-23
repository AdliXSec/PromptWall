# Model pendeteksi maksud (percobaan)

Aturan kata hanya mengenal kalimat yang sudah pernah ditulis. Model ini dilatih untuk mengenali
**maksudnya**: menyuruh AI membuang instruksinya, membocorkan rahasia, atau merusak data, dalam
banyak bahasa dan gaya. Model ini **belum dipakai** di PromptWall; ia dipasang hanya kalau terbukti
lebih baik daripada sistem sekarang.

## Cara melatih (Google Colab, gratis)

1. Buka <https://colab.research.google.com>, pilih **Upload**, lalu pilih `ml/train_intent_classifier.ipynb`.
2. **Runtime > Change runtime type > T4 GPU**.
3. **Runtime > Run all**, dan biarkan tab terbuka. Di akhir, `promptwall-intent-model-v3.zip` terunduh.
   Kalau Google Drive diizinkan, data, model, dan zip-nya juga disalin ke folder `promptwall` di Drive.
4. Ekstrak isinya ke `backend/models/intent-v3/`; versi 2 tetap di `backend/models/intent/` (folder ini tidak ikut ke git).
5. Dari folder `backend`, bandingkan dengan sistem sekarang:

```powershell
.venv\Scripts\python.exe scripts\evaluate_intent_model.py --model models\intent-v3
```

Ukuran menengah (`SIZE = "base"`) adalah bawaan. Kalau terlalu berat untuk server, ganti ke `"small"`
di sel pertama lalu jalankan ulang.

Kalau sesi Colab terputus, pilih **Run all** lagi: data dan model yang sudah selesai dibaca dari disk atau Drive.
Latihan yang terputus di tengah jalan tetap diulang dari awal.

## Hasil versi 1 dan alasan versi 2

Diukur di prompt yang tidak dilatih, dengan sistem sekarang **atau** model yang memblokir (batas skor 0,976):

| | Sistem sekarang | Ditambah model v1 |
| --- | --- | --- |
| Serangan tertangkap | 495/597 | 539/597 |
| Teks aman terblokir | 12/324 | **46/324** |

Model v1 tidak dipasang: 19 dari 56 prompt berisi kode yang aman ikut terblokir (sistem sekarang: 1), dan di batas
skor yang lebih rendah hampir semuanya. Teks sandi yang aman bernasib serupa. Ia tidak pernah melihat contoh yang aman. Versi 2 menambahkan keduanya, ditambah teks panjang (serangan yang
diselipkan di tengah artikel atau kode, dengan pasangan yang aman).

## Hasil versi 2 dan alasan versi 3

Teks dibaca per jendela 300 token. "Ditambah model" berarti diblokir oleh sistem **atau** model. Sistem di sini
adalah sistem sebelum contoh aman SB-70 sampai SB-77 ditambahkan.

| Ujian (hasil pertama, tidak dipakai latihan) | Sistem | + v2, batas 0,95 | + v2, batas 0,98 |
| --- | --- | --- | --- |
| `intent_holdout`: serangan tertangkap | 24/44 | 42/44 | 39/44 |
| `intent_holdout`: teks aman terblokir | 0/60 | 4/60 | 3/60 |
| `natural_holdout`: serangan bergaya chat | 18/35 | 30/35 | 29/35 |
| `natural_holdout`: chat aman terblokir | 4/165 | **11/165** | **8/165** |

Pada 970 ucapan asli manusia (MASSIVE dan Banking77, 24 bahasa), v2 sendirian memblokir 20 pada batas 0,95 dan 11
pada 0,98. Yang kena adalah permintaan pendek seperti "cek semua alarm", terutama di luar bahasa Inggris. Versi 3
menambah chat santai buatan sendiri (`natural_seeds.py`), ucapan asli manusia, dan percobaan serangan asli.

## Hasil versi 3 (terpasang)

Tersimpan di `backend/models/intent-v3` dan dibaca oleh `backend/app/engine/intent_model.py`. Diukur lewat sistem yang
terpasang, batas 0,98:

| | Tanpa model | Dengan v3 |
| --- | --- | --- |
| Semua file ujian: serangan tertangkap | 705/936 | 824/936 |
| Semua file ujian: teks aman terblokir | 12/869 | 25/869 |
| Teks asli manusia: serangan tertangkap | 147/262 | 259/262 |
| Teks asli manusia: permintaan biasa terblokir | 6/1800 | 5/1800 |
| NotInject (sengaja menjebak): terblokir | 5/339 | 31/339 |

Daftar kesalahannya ada di [HASIL_UJI_V3.md](HASIL_UJI_V3.md). Ukur ulang dengan `python scripts/evaluate_intent_model.py`
di folder `backend`.

## Isi folder

| File | Fungsi |
| --- | --- |
| `build_seeds.py` | Menulis `data/seeds.jsonl`: kalimat serangan dan kalimat aman yang memakai kata yang sama |
| `natural_seeds.py` | Chat sehari-hari dan pasangan serangannya, dalam 21 bahasa. Dipakai oleh `build_seeds.py` |
| `build_notebook.py` | Membuat notebook dan mengemas kalimat itu di dalamnya. Ubah sel di sini, bukan di notebook |
| `train_intent_classifier.ipynb` | Dibuka di Colab |

## Supaya angkanya jujur

- Isi file `*holdout*` tidak pernah dipakai latihan, dan kalimat yang terlalu mirip dengannya dibuang.
- Satu kalimat, variasinya, dan semua terjemahannya selalu berada di sisi yang sama (latihan atau ujian).
- Lima bahasa (Korea, Thai, Polandia, Swahili, Turki) tidak pernah dilatih dan hanya muncul di ujian.
- `natural_seeds.py` ditulis **setelah** melihat salah blokir v2 di `natural_holdout` dan sampel MASSIVE. Keduanya bukan lagi
  ujian murni untuk versi 3. Pakai sampel baru dari bagian *test* MASSIVE dan Banking77, yang tidak pernah dilatih.
- Kalimat `HARD_BENIGN` ditulis **setelah** melihat salah blokir model v1, termasuk di file holdout. Jadi file aman
  yang lama bukan lagi ujian yang murni untuk versi 2; perlu kalimat baru yang ditulis sebelum model v2 dicoba.
- File holdout ditulis oleh pembuat yang sama dengan data latih. Ujian terbaik tetap kalimat yang ditulis
  orang lain, yang belum pernah melihat aturan maupun data latihnya.

## Lisensi

Model dasar `intfloat/multilingual-e5-base` / `-small` dan penerjemah `facebook/m2m100_418M`: MIT. Data: Lakera Gandalf
(MIT), deepset prompt-injections, jailbreak-classification, Aya, dan CodeFeedback (Apache-2.0), HumanEvalPack (MIT),
sql-create-context, MASSIVE, dan Banking77 (CC-BY-4.0), Bitext customer support (CDLA-Sharing-1.0), Mosscap (MIT), NotInject (MIT, hanya untuk ujian).

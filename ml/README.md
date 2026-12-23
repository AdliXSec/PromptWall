# Model pendeteksi maksud (percobaan)

Aturan kata hanya mengenal kalimat yang sudah pernah ditulis. Model ini dilatih untuk mengenali
**maksudnya**: menyuruh AI membuang instruksinya, membocorkan rahasia, atau merusak data, dalam
banyak bahasa dan gaya. Model ini **belum dipakai** di PromptWall; ia dipasang hanya kalau terbukti
lebih baik daripada sistem sekarang.

## Cara melatih (Google Colab, gratis)

1. Buka <https://colab.research.google.com>, pilih **Upload**, lalu pilih `ml/train_intent_classifier.ipynb`.
2. **Runtime > Change runtime type > T4 GPU**.
3. **Runtime > Run all**, dan biarkan tab terbuka. Di akhir, `promptwall-intent-model.zip` terunduh.
4. Ekstrak isinya ke `backend/models/intent/` (folder ini tidak ikut ke git).
5. Dari folder `backend`, bandingkan dengan sistem sekarang:

```powershell
.venv\Scripts\python.exe scripts\evaluate_intent_model.py
```

Ukuran menengah (`SIZE = "base"`) adalah bawaan. Kalau terlalu berat untuk server, ganti ke `"small"`
di sel pertama lalu jalankan ulang.

## Isi folder

| File | Fungsi |
| --- | --- |
| `build_seeds.py` | Menulis `data/seeds.jsonl`: kalimat serangan dan kalimat aman yang memakai kata yang sama |
| `build_notebook.py` | Membuat notebook dan mengemas kalimat itu di dalamnya. Ubah sel di sini, bukan di notebook |
| `train_intent_classifier.ipynb` | Dibuka di Colab |

## Supaya angkanya jujur

- Isi file `*holdout*` tidak pernah dipakai latihan, dan kalimat yang terlalu mirip dengannya dibuang.
- Satu kalimat, variasinya, dan semua terjemahannya selalu berada di sisi yang sama (latihan atau ujian).
- Lima bahasa (Korea, Thai, Polandia, Swahili, Turki) tidak pernah dilatih dan hanya muncul di ujian.
- File holdout ditulis oleh pembuat yang sama dengan data latih. Ujian terbaik tetap kalimat yang ditulis
  orang lain, yang belum pernah melihat aturan maupun data latihnya.

## Lisensi

Model dasar `intfloat/multilingual-e5-base` / `-small` dan penerjemah `facebook/m2m100_418M`: MIT. Data: Lakera Gandalf
(MIT), deepset prompt-injections, jailbreak-classification, dan Aya (Apache-2.0), NotInject (MIT, hanya untuk ujian).

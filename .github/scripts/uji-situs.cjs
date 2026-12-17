// Uji otomatis sebelum rilis ke produksi. Gagal (exit 1) bila salah satu cek tidak lolos.
// Jalankan dari akar repo: node .github/scripts/uji-situs.cjs
const fs = require('fs');
const path = require('path');
const gagal = [];
const cek = (ok, pesan) => { console.log((ok ? 'LOLOS ' : 'GAGAL ') + pesan); if (!ok) gagal.push(pesan); };

const html = fs.readFileSync('index.html', 'utf8');
cek(html.length > 100000, `index.html berukuran wajar (${html.length} byte)`);
cek(/<\/html>\s*(<!--[\s\S]*?-->\s*)*$/i.test(html), 'index.html diakhiri </html>');

// Rahasia: tidak boleh ada kunci privat atau JWT berperan service_role di berkas situs.
for (const f of ['index.html', 'pengelola.html'].filter(f => fs.existsSync(f))) {
  const t = fs.readFileSync(f, 'utf8');
  cek(!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(t), `${f}: tidak memuat kunci privat`);
  const jwts = t.match(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+/g) || [];
  const svc = jwts.filter(j => { try { return /service_role/.test(Buffer.from(j.split('.')[1], 'base64url').toString()); } catch { return false; } });
  cek(svc.length === 0, `${f}: tidak memuat kunci service_role (${jwts.length} JWT diperiksa)`);
}

// Gambar yang dirujuk index.html harus ada di repo.
const refs = [...new Set((html.match(/img\/[A-Za-z0-9._-]+\.(?:jpe?g|png|webp|svg|gif)/g) || []))];
const hilang = refs.filter(r => !fs.existsSync(r));
cek(hilang.length === 0, `semua ${refs.length} gambar yang dirujuk ada` + (hilang.length ? ': hilang ' + hilang.join(', ') : ''));

// Uji browser: halaman termuat tanpa error JavaScript.
(async () => {
  let chromium;
  try { ({ chromium } = require('playwright')); } catch { cek(false, 'playwright tersedia'); return selesai(); }
  const b = await chromium.launch();
  const p = await b.newPage();
  const err = [];
  p.on('pageerror', e => err.push(e.message));
  await p.goto('file://' + path.resolve('index.html'), { waitUntil: 'load', timeout: 60000 });
  await p.waitForTimeout(3000);
  const judul = await p.title();
  await b.close();
  cek(err.length === 0, `tanpa error JavaScript saat dimuat` + (err.length ? ': ' + err.slice(0, 3).join(' | ') : ''));
  cek(/KTT/.test(judul), `judul halaman memuat "KTT" (${judul})`);
  selesai();
})();
function selesai() {
  console.log(gagal.length ? `\n${gagal.length} cek GAGAL. Rilis dihentikan.` : '\nSemua cek LOLOS.');
  process.exit(gagal.length ? 1 : 0);
}

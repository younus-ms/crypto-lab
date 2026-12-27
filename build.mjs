// سكربت البناء: يدمج القالب والأنماط والمكتبات وملفات المحطات في ملف HTML واحد
// مستقل تمامًا (بدون مكتبات ولا شبكة):  node build.mjs  →  Crypto-Lab.html
import fs from 'node:fs';
import path from 'node:path';
const root = path.dirname(new URL(import.meta.url).pathname);
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');

// المحطات: كل ملف بالشكل station-NNN-*.js محطة واحدة، والترتيب أبجدي = ترتيب الأرقام
const stationFiles = fs.readdirSync(root)
  .filter(f => /^station-\d+.*\.js$/.test(f))
  .sort();
const stations = stationFiles.map(f => `/* ---- ${f} ---- */\n` + read(f)).join('\n\n');

// المكتبات: الترتيب مهم — الأساسيات أولًا ثم الأدوات
const libs = ['crypto-lib.js', 'crypto-hash.js', 'crypto-scrypt.js', 'crypto-argon.js', 'crypto-pk.js', 'crypto-ui.js']
  .filter(f => fs.existsSync(path.join(root, f)))
  .map(f => read(f)).join('\n');
const core = read('core.js');

let html = read('template.html');
html = html.replace('/*{{STYLES}}*/', () => read('styles.css'))
           .replace('/*{{CORE}}*/', () => libs + '\n' + core)
           .replace('/*{{STATIONS}}*/', () => stations);

fs.writeFileSync(path.join(root, 'Crypto-Lab.html'), html);
console.log('stations:', stationFiles.length, '| built:', (Buffer.byteLength(html) / 1024).toFixed(1) + ' KB');

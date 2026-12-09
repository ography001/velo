// Run once after `npx cap add android`:  node setup-android.js
// Copies the native plugin into the Android project and adds the manifest permissions.
const fs = require('fs'), path = require('path');

const cfg = JSON.parse(fs.readFileSync('capacitor.config.json', 'utf8'));
const pkg = cfg.appId;
const javaDir = path.join('android', 'app', 'src', 'main', 'java', ...pkg.split('.'));
const manifest = path.join('android', 'app', 'src', 'main', 'AndroidManifest.xml');

if (!fs.existsSync(manifest)) {
  console.error('No android/ project found. Run `npx cap add android` first.');
  process.exit(1);
}

// 1. plugin + MainActivity (package line rewritten to match appId)
fs.mkdirSync(javaDir, { recursive: true });
for (const f of ['VeloPlugin.java', 'MainActivity.java']) {
  const code = fs.readFileSync(fs.existsSync(f) ? f : path.join('native', f), 'utf8').replace(/^package .*;/m, `package ${pkg};`);
  fs.writeFileSync(path.join(javaDir, f), code);
  console.log('wrote', path.join(javaDir, f));
}

// 2. permissions
let xml = fs.readFileSync(manifest, 'utf8');
const want = [
  'android.permission.INTERNET',
  'android.permission.ACCESS_NETWORK_STATE',
  'android.permission.ACCESS_WIFI_STATE',
  'android.permission.CHANGE_WIFI_MULTICAST_STATE',
];
const missing = want.filter(p => !xml.includes(`"${p}"`));
if (missing.length) {
  const lines = missing.map(p => `    <uses-permission android:name="${p}" />`).join('\n');
  xml = xml.replace(/<\/application>/, `</application>\n\n${lines}`);
  fs.writeFileSync(manifest, xml);
  console.log('added permissions:', missing.join(', '));
} else {
  console.log('permissions already present');
}
console.log('\nDone. Now run: npx cap sync android && npx cap open android');

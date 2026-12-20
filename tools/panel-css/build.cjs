// From tools/panel-css: npm ci --ignore-scripts && npm run build
// Generated styles are checked in. Normal Go builds need neither Node nor npm.
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');

for (const page of ['index.html', 'static/mockup.html']) {
  const file = `../../cmd/panel/web/${page}`;
  const html = fs.readFileSync(file, 'utf8');
  const css = execFileSync(process.execPath, [require.resolve('tailwindcss/lib/cli.js'),
    '--config', 'tailwind.config.cjs', '--minify'], {
    env: {...process.env, PANEL_PAGE: page}, encoding: 'utf8'
  }).trim();
  if (!css || /<\/style|\{\{|@import|url\(/i.test(css)) throw Error(`Unsafe CSS: ${page}`);
  const slot = /<style id="panel-utilities">[\s\S]*?<\/style>/;
  if (!slot.test(html)) throw Error(`Missing CSS slot: ${page}`);
  const output = html.replace(slot, () => `<style id="panel-utilities">${css}</style>`);
  if (output === html) continue;
  if (process.argv.includes('--check')) throw Error(`Stale CSS: ${page}; run npm run build`);
  fs.writeFileSync(file, output);
}

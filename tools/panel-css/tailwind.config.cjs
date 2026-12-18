const fs = require('node:fs');
const mockup = process.env.PANEL_PAGE === 'static/mockup.html';
const html = fs.readFileSync(`../../cmd/panel/web/${process.env.PANEL_PAGE}`, 'utf8');

module.exports = {
  // Include JS templates, className and classList; never scan generated CSS.
  // Keep runtime utilities as complete tokens, not interpolated fragments.
  content: [{raw: html.slice(html.indexOf('<body')), extension: 'html'}],
  darkMode: ['selector', '[data-theme="dark"]'],
  theme: {extend: {
    colors: mockup ? {
      base: {900:'#0d1117', 800:'#161b22', 700:'#21262d', 600:'#30363d'},
      acc: {DEFAULT:'#58a6ff', dim:'#1f6feb'},
      ok:'#3fb950', warn:'#d29922', bad:'#f85149'
    } : {
      base: {900:'#0a0e1a', 800:'#11162a', 700:'#1a2138', 600:'#1e2745'},
      acc: {DEFAULT:'#00E5FF', dim:'#0b6478'},
      ok:'#00ffa3', warn:'#ffb020', bad:'#ff3b6b'
    },
    fontFamily: {mono:['ui-monospace','SFMono-Regular','Menlo','monospace']}
  }}
};

// These files double as GitHub articles. Accept a small, text-only Markdown subset;
// never interpret server responses as HTML or allow URLs supplied by a document.
export function parseGuide(source) {
  const topics = [];
  let group, current;
  for (const raw of source.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('# ')) continue;
    if (line.startsWith('## ')) {
      group = line.slice(3);
      current = null;
      continue;
    }
    const heading = /^### (.+) <!-- ([a-z0-9-]+) -->$/.exec(line);
    if (heading && group) {
      current = {group, title:heading[1], id:heading[2], lines:[]};
      topics.push(current);
      continue;
    }
    if (!current || line.startsWith('#')) throw Error('Invalid guide');
    if (line.startsWith('![')) {
      const image = /^!\[([^\]]+)\]\(([a-z0-9-]+\.webp)\)$/.exec(line);
      if (!image || current.image) throw Error('Invalid illustration');
      current.image = {alt:image[1], file:image[2]};
    } else current.lines.push(line);
  }
  if (!topics.length || topics.some(t=>!t.lines.length)) throw Error('Incomplete guide');
  return topics;
}

export async function renderGuide(body, lang, id, signal) {
  const en = lang === 'en';
  const asset = name => new URL(name + new URL(import.meta.url).search, import.meta.url);
  // Check authorization on every open, including after logout in another tab.
  const response = await fetch(asset(en?'en.md':'ru.md'), {signal, redirect:'error',cache:'no-store'});
  if (!response.ok) throw Error('Guide not available');
  const topics = parseGuide(await response.text());
  if (signal.aborted || !body.closest('dialog')?.open) return;
  function element(tag, text) {
    const el = document.createElement(tag);
    if (text) el.textContent = text;
    return el;
  }
  function button(text, action) {
    const el = element('button', text);
    el.type='button'; el.onclick=action;
    return el;
  }
  const style = element('style', `
    #guide-body{padding:0 20px 24px;line-height:1.55;overflow-wrap:anywhere;font-size:15px}
    #guide-body h2{font-size:clamp(21px,4vw,27px);font-weight:700;line-height:1.25;margin:8px 0 16px}
    #guide-body h3,#guide-body small{display:block;color:var(--acc);font-size:13px;font-weight:600;margin:22px 0 7px}
    #guide-body button{display:block;text-align:left;width:100%;min-height:44px;padding:10px 12px;border-radius:10px;background:var(--cell);border:1px solid var(--border);margin:5px 0}
    #guide-body button:hover{border-color:var(--acc)}
    #guide-body [data-jump]::after{content:'›';float:right;color:var(--muted)}
    #guide-find{width:100%;min-height:44px;background:var(--cell);color:var(--text);border:1px solid var(--border);border-radius:12px;padding:8px 12px;font-size:16px}
    #guide-body p{margin:12px 0}
    #guide-body img{display:block;max-width:100%;height:auto;margin:18px auto;border:1px solid var(--border);border-radius:12px}
    #guide-body #guide-index{width:auto;color:var(--acc);padding:4px 12px}
    #guide-body .guide-results{color:var(--muted);font-size:13px}
  `);
  body.before(style);
  const title = element('h2', en?'XKIT user guide':'Руководство XKIT');
  const search = element('input');
  search.id='guide-find'; search.type='search'; search.autocomplete='off';
  search.placeholder=en?'Search by feature or question':'Поиск по названию или тексту';
  search.setAttribute('aria-label',en?'Search the guide':'Поиск по руководству');
  const status = element('p'); status.className='guide-results'; status.setAttribute('role','status');
  const list = element('div');
  const normalize = s=>s.toLowerCase().replaceAll('ё','е');
  function results() {
    const words = normalize(search.value).trim().split(/\s+/);
    list.replaceChildren();
    let last, count=0;
    for (const topic of topics) {
      const haystack = normalize([topic.group,topic.title,...topic.lines].join(' '));
      if (!words.every(word=>haystack.includes(word))) continue;
      if (topic.group!==last) {
        last=topic.group;
        list.append(element('h3',last));
      }
      const row = button(topic.title,()=>show(topic,row));
      row.dataset.jump=topic.id;
      list.append(row); count++;
    }
    status.textContent=count ? (en?'Topics: ':'Тем: ')+count : (en?'No matches. Try a shorter query.':'Ничего не найдено. Попробуйте сократить запрос.');
  }
  function index(row, scroll=0) {
    body.replaceChildren(title,search,status,list);
    body.scrollTop=scroll;
    if (row) row.focus({preventScroll:true});
  }
  function show(topic,row) {
    const scroll=body.scrollTop;
    const contents=button(en?'All topics':'Все темы',()=>index(row,scroll));
    contents.id='guide-index';
    const article=element('article');article.dataset.topic=topic.id;
    const heading=element('h2',topic.title);heading.tabIndex=-1;heading.style.outline='none';
    article.append(element('small',topic.group),heading);
    for (const line of topic.lines) article.append(element('p',line));
    body.replaceChildren(contents,article);
    body.scrollTop=0;heading.focus({preventScroll:true});
    // Only the open topic gets an image. Keep the text usable on a failed transfer.
    if (topic.image) {
      const img=element('img');img.alt=topic.image.alt;img.decoding='async';
      img.onerror=()=>img.replaceWith(element('p',en?'Illustration unavailable':'Иллюстрация недоступна'));
      img.src=asset(topic.image.file);article.append(img);
    }
  }
  search.oninput=results;
  results();
  const topic=topics.find(t=>t.id===id);
  if (topic) show(topic); else index();
}

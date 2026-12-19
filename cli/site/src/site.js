// Copy buttons on code blocks, the screenshot tabs and the latest version on the landing page. Progressive enhancement only.
document.querySelectorAll('pre').forEach(pre => {
  const b = document.createElement('button');
  b.className = 'copy'; b.type = 'button'; b.textContent = 'Copy';
  b.addEventListener('click', () => copy(pre.querySelector('code')?.innerText ?? pre.innerText, b));
  pre.appendChild(b);
});
document.querySelectorAll('[data-copy]').forEach(b => b.addEventListener('click', () => copy(b.getAttribute('data-copy'), b)));
function copy(text, button) {
  navigator.clipboard?.writeText(text.trimEnd()).then(() => {
    const old = button.textContent; button.textContent = 'Copied';
    setTimeout(() => { button.textContent = old; }, 1400);
  });
}
document.querySelectorAll('[role="tablist"]').forEach(list => {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  const select = t => tabs.forEach(x => {
    const on = x === t;
    x.setAttribute('aria-selected', on);
    document.getElementById(x.getAttribute('aria-controls')).hidden = !on;
  });
  tabs.forEach(t => t.addEventListener('click', () => select(t)));
});
// Every merge to main is released, so the version is looked up rather than baked into the page.
const latest = document.querySelector('[data-latest-release]');
if (latest) {
  fetch('https://api.github.com/repos/mpsoares/tromba/releases/latest', { headers: { Accept: 'application/vnd.github+json' } })
    .then(r => (r.ok ? r.json() : null))
    .then(r => { if (r && /^v\d+\.\d+\.\d+$/.test(r.tag_name)) latest.textContent = r.tag_name; })
    .catch(() => {});
}

// Sign-in page: show the notices the current role may read.
import { audiencesFor, loadAnnouncements } from './api.js';
import { session } from './session.js';

function render(list, items) {
  list.textContent = '';
  if (!items.length) {
    const li = document.createElement('li');
    li.className = 'faint';
    li.textContent = 'No notices.';
    list.appendChild(li);
    return;
  }
  for (const a of items) {
    const li = document.createElement('li');
    if (a.title) {
      const t = document.createElement('strong');
      t.textContent = a.title;
      li.appendChild(t);
    }
    const p = document.createElement('p');
    p.textContent = a.body;
    li.appendChild(p);
    list.appendChild(li);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const list = document.getElementById('notice-list');
  if (!list) return;
  session.load();
  const audiences = audiencesFor(session.role || 'guest');
  Promise.all(audiences.map(loadAnnouncements))
    .then((all) => render(list, all.flatMap((r) => r.announcements || [])))
    .catch(() => render(list, []));
});

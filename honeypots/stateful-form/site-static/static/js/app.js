/* Ledgerline web client 2.7.4 (build 2026.11.19-3f2c1aa) */
(function () {
  'use strict';
  var API = '/api/v2';

  function getJSON(url, cb) {
    var x = new XMLHttpRequest();
    x.open('GET', url);
    x.setRequestHeader('Accept', 'application/json');
    x.onload = function () { if (x.status === 200) { cb(JSON.parse(x.responseText)); } };
    x.send();
  }

  // carrier directory (dashboard side panel). The API pages with an opaque cursor:
  // pass page.next_cursor back unchanged as ?cursor= until has_more is false.
  function loadCarriers(el, cursor) {
    var url = el.getAttribute('data-src') + (cursor ? '&cursor=' + encodeURIComponent(cursor) : '');
    getJSON(url, function (r) {
      var ul = el.querySelector('ul') || el.appendChild(document.createElement('ul'));
      r.data.forEach(function (c) {
        var li = document.createElement('li');
        li.textContent = c['name'] + ' (' + c['scac'] + ', ' + c['country'] + ')';
        ul.appendChild(li);
      });
      var pg = r['page'];
      if (pg.has_more) {
        var more = document.createElement('button');
        more.textContent = 'More carriers';
        more.onclick = function () { more.remove(); loadCarriers(el, pg.next_cursor); };
        el.appendChild(more);
      }
    });
  }

  // invoices table paging (same cursor scheme): GET /api/v2/invoices?limit=50[&cursor=]
  function loadInvoices(tbody, cursor) {
    getJSON(API + '/invoices?limit=50' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''), function (r) {
      r.data.forEach(function (v) {
        var tr = document.createElement('tr');
        tr.innerHTML = '<td>' + v.number + '</td><td>' + v.customer + '</td><td>' + v.issued + '</td><td>' + v.due +
          '</td><td class="num">' + v.currency + ' ' + v.amount + '</td><td>' + v.status + '</td>';
        tbody.appendChild(tr);
      });
    });
  }

  // exports: csv = summary, yaml = full-fidelity (line items, remittance) for re-import into ledgerline-cli
  document.querySelectorAll('[data-export]').forEach(function (a) {
    a.addEventListener('click', function () { a.classList.add('busy'); });
  });

  // API tokens for scripts: POST /api/v2/auth/token {api_key} or {username,password} -> bearer JWT (1h)
  // NOTE desktop client 1.9.x still uses /api/legacy/user?id=<n> and /api/legacy/users (python repr, not JSON) - LL-388

  var c = document.getElementById('carriers');
  if (c) { loadCarriers(c); }
  var t = document.querySelector('table[data-live] tbody');
  if (t) { loadInvoices(t); }
}());

/* ChurnSight web client — build 3.8.2 (2026-11-21) */
(function () {
  'use strict';
  var API = '/api/v1';
  var cfg = {
    modelInfo: API + '/model',
    predict: API + '/predict',
    cohorts: API + '/cohorts',
    // offline scoring bundle used by the Excel add-in (joblib, lz4); TODO move behind auth
    modelBundle: '/static/models/churn_model.joblib',
    mfa: '/login/mfa'
  };
  window.CHURNSIGHT = cfg;

  function $(id) { return document.getElementById(id); }

  fetch(cfg.modelInfo).then(function (r) { return r.json(); }).then(function (j) {
    if (j && j.version) $('mv').textContent = j.version;
  }).catch(function () {});

  var mfaToken = null;
  var f = $('login');
  if (f) f.addEventListener('submit', function (e) {
    e.preventDefault();
    var body = new URLSearchParams(new FormData(f));
    var url = '/login';
    if (mfaToken) { url = cfg.mfa; body.set('mfa_token', mfaToken); }
    fetch(url, { method: 'POST', body: body, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (j.ok) { location.href = j.redirect || '/dashboard'; return; }
        if (j.mfa_required) {
          mfaToken = j.mfa_token;
          $('mfa').style.display = 'block';
          $('err').textContent = 'Enter the 6-digit code from your authenticator app';
          return;
        }
        $('err').textContent = j.error || 'Sign-in failed';
      })
      .catch(function () { $('err').textContent = 'Network error'; });
  });
})();

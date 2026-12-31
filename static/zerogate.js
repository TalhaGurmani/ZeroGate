(function () {
  'use strict';

  var root = document.documentElement;
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function store(key, val) {
    try { if (val === undefined) return localStorage.getItem(key); localStorage.setItem(key, val); } catch (e) { return null; }
  }

  /* ── Theme ─────────────────────────────────────────────────────────────── */
  function applyTheme(t) {
    root.setAttribute('data-theme', t);
    root.setAttribute('data-bs-theme', t);
    document.querySelectorAll('[data-theme-toggle]').forEach(function (b) {
      var dark = t === 'dark';
      b.setAttribute('aria-pressed', dark ? 'true' : 'false');
      var label = b.querySelector('[data-theme-label]');
      var icon = b.querySelector('i');
      if (label) label.textContent = dark ? 'Light mode' : 'Dark mode';
      if (icon) icon.className = 'bi ' + (dark ? 'bi-sun' : 'bi-moon-stars');
    });
    document.dispatchEvent(new CustomEvent('zg:theme', { detail: t }));
  }
  applyTheme(root.getAttribute('data-theme') || 'light');
  document.querySelectorAll('[data-theme-toggle]').forEach(function (b) {
    b.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      store('zg-theme', next);
      applyTheme(next);
    });
  });

  /* ── Mobile navigation ─────────────────────────────────────────────────── */
  var body = document.body;
  function setNav(open) { body.classList.toggle('nav-open', open); }
  document.querySelectorAll('[data-nav-toggle]').forEach(function (b) {
    b.addEventListener('click', function () { setNav(!body.classList.contains('nav-open')); });
  });
  var scrim = document.querySelector('.scrim');
  if (scrim) scrim.addEventListener('click', function () { setNav(false); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') setNav(false); });

  var icons = { success: 'bi-check-circle-fill', danger: 'bi-x-octagon-fill', warning: 'bi-exclamation-triangle-fill', info: 'bi-info-circle-fill' };
  function dismiss(el) {
    if (!el || el.classList.contains('leaving')) return;
    el.classList.add('leaving');
    setTimeout(function () { el.remove(); }, 260);
  }
  document.querySelectorAll('.toast-zg').forEach(function (t, i) {
    var cat = t.getAttribute('data-cat') || 'info';
    var ic = t.querySelector('.t-icon'); if (ic) ic.className = 't-icon bi ' + (icons[cat] || icons.info);
    var close = t.querySelector('.t-close'); if (close) close.addEventListener('click', function () { dismiss(t); });
    var life = cat === 'danger' ? 8000 : 4800;
    var timer = setTimeout(function () { dismiss(t); }, life + i * 400);
    t.addEventListener('mouseenter', function () { clearTimeout(timer); });
    t.addEventListener('mouseleave', function () { timer = setTimeout(function () { dismiss(t); }, 1800); });
  });

  /* ── Confirm dialog for destructive forms ──────────────────────────────── */
  var modalEl = document.getElementById('confirmModal');
  if (modalEl && window.bootstrap) {
    var modal = new bootstrap.Modal(modalEl);
    var pending = null;
    document.querySelectorAll('form[data-confirm]').forEach(function (f) {
      f.addEventListener('submit', function (e) {
        if (f.dataset.confirmed === '1') return;
        e.preventDefault();
        pending = f;
        modalEl.querySelector('[data-confirm-title]').textContent = f.getAttribute('data-confirm-title') || 'Are you sure?';
        modalEl.querySelector('[data-confirm-body]').textContent = f.getAttribute('data-confirm');
        modalEl.querySelector('[data-confirm-ok]').textContent = f.getAttribute('data-confirm-label') || 'Confirm';
        modal.show();
      });
    });
    modalEl.querySelector('[data-confirm-ok]').addEventListener('click', function () {
      if (!pending) return;
      pending.dataset.confirmed = '1';
      modal.hide();
      pending.submit();
    });
  }

  /* ── Loading state on submit ───────────────────────────────────────────── */
  document.querySelectorAll('form[data-loading]').forEach(function (f) {
    f.addEventListener('submit', function () {
      if (!f.checkValidity()) return;
      var b = f.querySelector('[type="submit"]');
      if (b) { b.classList.add('is-loading'); var l = b.querySelector('[data-label]'); if (l && b.dataset.loadingText) l.textContent = b.dataset.loadingText; }
    });
  });

  /* ── Password reveal ───────────────────────────────────────────────────── */
  document.querySelectorAll('[data-reveal]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var input = document.getElementById(btn.getAttribute('data-reveal'));
      if (!input) return;
      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      btn.querySelector('i').className = 'bi ' + (show ? 'bi-eye-slash' : 'bi-eye');
    });
  });

  /* ── Clickable table rows ──────────────────────────────────────────────── */
  document.querySelectorAll('tr[data-href]').forEach(function (tr) {
    tr.addEventListener('click', function (e) {
      if (e.target.closest('a, button, form, input, label')) return;
      window.location.href = tr.getAttribute('data-href');
    });
  });

  /* ── Progress bars fill in once on load ────────────────────────────────── */
  function fillBars() {
    document.querySelectorAll('.progress-zg > i[data-w]').forEach(function (bar) {
      var w = bar.getAttribute('data-w');
      if (reduce) { bar.style.width = w + '%'; return; }
      requestAnimationFrame(function () { requestAnimationFrame(function () { bar.style.width = w + '%'; }); });
    });
    document.querySelectorAll('.scale .pin[data-pos]').forEach(function (pin) {
      var p = pin.getAttribute('data-pos');
      if (reduce) { pin.style.left = p + '%'; return; }
      requestAnimationFrame(function () { requestAnimationFrame(function () { pin.style.left = p + '%'; }); });
    });
  }
  fillBars();
})();

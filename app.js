/**
 * 钥匙与锁：读入 payload（密文），跟密码打交道，解锁后把正文塞进页面。
 * 两个页面（index.html / archive.html）共用这一份，区别只在加载哪个 payload。
 */
(function () {
  var payload = window.PLUM_PAYLOAD;
  var gate = document.getElementById('gate');
  var form = document.getElementById('gate-form');
  var input = document.getElementById('pw');
  var error = document.getElementById('gate-error');
  var button = document.getElementById('enter');
  var remember = document.getElementById('remember');
  var app = document.getElementById('app');

  var KEY_LOCAL = 'plum-key';
  var KEY_SESSION = 'plum-key-session';
  var enc = new TextEncoder();
  var dec = new TextDecoder();

  if (!payload) {
    error.textContent = 'payload 没加载上。';
    return;
  }

  if (!window.crypto || !window.crypto.subtle) {
    error.textContent = '浏览器不支持 WebCrypto（需要用 https 或 localhost 打开）';
    button.disabled = true;
    return;
  }

  function b64ToBytes(s) {
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    var view = new Uint8Array(bytes);
    var bin = '';
    for (var i = 0; i < view.length; i++) bin += String.fromCharCode(view[i]);
    return btoa(bin);
  }

  function deriveKey(password) {
    return crypto.subtle
      .importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey'])
      .then(function (baseKey) {
        return crypto.subtle.deriveKey(
          {
            name: 'PBKDF2',
            salt: b64ToBytes(payload.salt),
            iterations: payload.iter,
            hash: 'SHA-256',
          },
          baseKey,
          { name: 'AES-GCM', length: 256 },
          true,
          ['decrypt'],
        );
      });
  }

  function decryptWith(key) {
    return crypto.subtle
      .decrypt({ name: 'AES-GCM', iv: b64ToBytes(payload.iv) }, key, b64ToBytes(payload.data))
      .then(function (plain) {
        return dec.decode(plain);
      });
  }

  function keyFromSaved(b64) {
    return crypto.subtle.importKey('raw', b64ToBytes(b64), 'AES-GCM', false, ['decrypt']);
  }

  function initCounters() {
    var year = new Date().getFullYear();

    function read(key) {
      try {
        var saved = JSON.parse(localStorage.getItem(key) || 'null');
        return saved && saved.year === year && isFinite(saved.count)
          ? Math.max(0, Math.floor(saved.count))
          : 0;
      } catch (e) {
        return 0;
      }
    }

    function write(key, count) {
      try {
        localStorage.setItem(key, JSON.stringify({ year: year, count: count }));
      } catch (e) {
        /* 存不进去也不影响这次计数 */
      }
    }

    function replay(node, className) {
      node.classList.remove(className);
      void node.offsetWidth;
      node.classList.add(className);
    }

    Array.prototype.forEach.call(document.querySelectorAll('[data-counter]'), function (root) {
      var key = root.getAttribute('data-counter');
      var bite = root.querySelector('button');
      var tally = root.querySelector('[data-tally]');
      var pop = root.querySelector('.pop');
      if (!key || !bite || !tally) return;

      var count = read(key);
      tally.textContent = String(count);

      bite.addEventListener('click', function () {
        count += 1;
        tally.textContent = String(count);
        write(key, count);
        if (pop) replay(pop, 'is-popping');
        replay(tally, 'is-bumped');
      });
    });
  }

  // 日报页：?issue=N 时只显示那一期，否则显示目录
  function route() {
    var index = document.getElementById('issue-index');
    var view = document.getElementById('issue-view');
    var articles = document.querySelectorAll('[data-issue]');
    if (!index || !view || !articles.length) return;

    var n = null;
    try {
      n = new URLSearchParams(location.search).get('issue');
    } catch (e) {
      n = null;
    }

    var target = n ? document.querySelector('[data-issue="' + n + '"]') : null;

    Array.prototype.forEach.call(articles, function (a) {
      a.hidden = a !== target;
    });
    index.hidden = !!target;
    view.hidden = !target;

    var heading = target ? target.querySelector('.story-title') : null;
    document.title = heading ? heading.textContent + ' · 普拉姆日报' : '普拉姆日报';

    window.scrollTo(0, 0);
  }

  function show(html) {
    app.innerHTML = html;
    app.hidden = false;
    gate.hidden = true;
    initCounters();
    route();
  }

  function fail() {
    error.textContent = '密码不对。';
    gate.classList.remove('shake');
    void gate.offsetWidth;
    gate.classList.add('shake');
  }

  function savedKey() {
    try {
      return localStorage.getItem(KEY_LOCAL) || sessionStorage.getItem(KEY_SESSION);
    } catch (e) {
      return null;
    }
  }

  // 之前解锁过就直接开门（刷新、或者从首页跳到过刊本）
  var saved = savedKey();
  if (saved) {
    keyFromSaved(saved)
      .then(decryptWith)
      .then(show)
      .catch(function () {
        try {
          localStorage.removeItem(KEY_LOCAL);
          sessionStorage.removeItem(KEY_SESSION);
        } catch (e) {
          /* ignore */
        }
      });
  }

  // 目录↔单期之间切换，不整页刷新
  document.addEventListener('click', function (event) {
    var link = event.target && event.target.closest ? event.target.closest('a[data-route]') : null;
    if (!link) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button > 0) return;
    event.preventDefault();
    history.pushState(null, '', link.getAttribute('href'));
    route();
  });

  window.addEventListener('popstate', route);

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    if (!input.value) return;

    error.textContent = '';
    button.disabled = true;

    deriveKey(input.value)
      .then(function (key) {
        return decryptWith(key).then(function (html) {
          crypto.subtle.exportKey('raw', key).then(
            function (raw) {
              var b64 = bytesToB64(raw);
              try {
                // 本标签页内跳转不用再输一次
                sessionStorage.setItem(KEY_SESSION, b64);
                if (remember.checked) localStorage.setItem(KEY_LOCAL, b64);
                else localStorage.removeItem(KEY_LOCAL);
              } catch (e) {
                /* 存不了就算了 */
              }
            },
            function () {},
          );
          show(html);
        });
      })
      .catch(fail)
      .then(function () {
        button.disabled = false;
      });
  });
})();

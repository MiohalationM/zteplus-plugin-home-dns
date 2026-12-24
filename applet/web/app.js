(function () {
  'use strict';

  var sdk = window.ZTEPlusSDK;
  var state = {
    config: null,
    presets: [],
    status: null,
    hostUpstreamDNS: '',
    guardPaused: false,
    pauseRemainingS: 0,
    pauseTimer: null
  };

  function el(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function syncHeight() {
    if (sdk && typeof sdk.syncHeight === 'function') {
      sdk.syncHeight();
    }
  }

  function apiRequest(path, method, payload) {
    var opts = { method: method || 'GET' };
    if (payload !== undefined) {
      opts.headers = { 'Content-Type': 'application/json' };
      opts.body = JSON.stringify(payload);
    }
    if (sdk && typeof sdk.api === 'function') {
      return sdk.api(path, opts);
    }
    return fetch(path, Object.assign({ credentials: 'same-origin' }, opts)).then(function (res) {
      return res.json().then(function (data) {
        if (!res.ok) throw new Error((data && data.error) || ('请求失败 (' + res.status + ')'));
        return data;
      });
    });
  }

  function showToast(msg, kind) {
    var box = el('global-toast');
    if (!msg) {
      box.className = 'hint hidden top-gap';
      box.textContent = '';
      syncHeight();
      return;
    }
    box.className = 'hint top-gap ' + (kind || 'blue');
    box.textContent = msg;
    syncHeight();
  }

  function showInlineError(id, msg) {
    var box = el(id);
    if (!msg) {
      box.className = id === 'guard-error' || id === 'fwd-error' || id === 'upstream-error'
        ? 'hint red hidden'
        : 'hint red hidden top-gap-sm';
      box.textContent = '';
    } else {
      box.className = id === 'guard-error' || id === 'fwd-error' || id === 'upstream-error'
        ? 'hint red'
        : 'hint red top-gap-sm';
      box.textContent = msg;
    }
    syncHeight();
  }

  function formatDuration(sec) {
    var s = Math.max(0, Math.floor(sec || 0));
    var m = Math.floor(s / 60);
    var r = s % 60;
    return String(m).padStart(2, '0') + ':' + String(r).padStart(2, '0');
  }

  function actionBadgeMeta(action) {
    switch (action) {
      case 'local':
        return { cls: 'badge blue', label: '本地命中' };
      case 'forward':
        return { cls: 'badge violet', label: '条件转发' };
      case 'blocked':
        return { cls: 'badge amber', label: '已拦截' };
      case 'error':
        return { cls: 'badge red', label: '解析异常' };
      default:
        return { cls: 'badge muted', label: '正常解析' };
    }
  }

  function linesToList(text) {
    return String(text || '')
      .split(/\r?\n/)
      .map(function (line) { return line.trim(); })
      .filter(function (line) { return line.length > 0; });
  }

  function renderStatus(st) {
    state.status = st;
    var badge = el('status-badge');
    badge.className = 'badge green';
    badge.textContent = '运行中';

    el('listen-subtitle').textContent =
      '监听 ' + st.dns_listen + ' · 路由器地址 ' + st.lan_ip + ' · 本地域名 ' + st.enabled_host_count + '/' + st.host_count + ' 条';

    var m = st.metrics || {};
    el('m-total').textContent = String(m.total_queries || 0);
    el('m-local').textContent = String(m.local_hits || 0);
    el('m-blocked').textContent = String(m.blocked_hits || 0);
    el('m-latency').textContent = String(m.avg_latency_ms || 0) + ' ms';

    state.guardPaused = Boolean(st.guard && st.guard.paused);
    state.pauseRemainingS = (st.guard && st.guard.pause_remaining_s) || 0;
    updateGuardBadgeAndPauseButton();

    renderQueries(st.recent_queries || []);
    syncHeight();
  }

  function updateGuardBadgeAndPauseButton() {
    var guardEnabled = false;
    if (state.config && state.config.guard) {
      guardEnabled = Boolean(state.config.guard.enabled);
    } else if (state.status && state.status.guard) {
      guardEnabled = Boolean(state.status.guard.enabled);
    }
    var badge = el('guard-badge');
    var btn = el('guard-pause-btn');

    if (!guardEnabled) {
      badge.className = 'badge muted';
      badge.textContent = '未开启';
      btn.className = 'btn hidden';
      return;
    }

    btn.className = 'btn';
    if (state.guardPaused && state.pauseRemainingS > 0) {
      badge.className = 'badge amber';
      badge.textContent = '已暂停 ' + formatDuration(state.pauseRemainingS);
      btn.textContent = '立即恢复';
    } else {
      badge.className = 'badge green';
      badge.textContent = '守护中';
      btn.textContent = '暂停 30 分钟';
    }
  }

  function renderHosts() {
    var wrap = el('hosts-list');
    clearNode(wrap);
    var hosts = (state.config && state.config.hosts) || [];
    if (hosts.length === 0) {
      wrap.appendChild(makeEl('div', 'empty', '还没有自定义内网域名，点击右上角「+ 添加域名」开始设置。'));
      return;
    }
    hosts.forEach(function (h) {
      var row = makeEl('div', 'host-item' + (h.enabled ? '' : ' is-disabled'));
      var main = makeEl('div', 'host-main');
      var title = makeEl('div', 'host-title');
      title.appendChild(makeEl('span', '', h.domain));
      if (h.domain.indexOf('*.') === 0) {
        title.appendChild(makeEl('span', 'badge teal', '通配符'));
      }
      if (!h.enabled) {
        title.appendChild(makeEl('span', 'badge muted', '已停用'));
      }
      main.appendChild(title);

      var meta = makeEl('div', 'host-meta');
      var addrs = [];
      if (h.ipv4) addrs.push('IPv4 ' + h.ipv4);
      if (h.ipv6) addrs.push('IPv6 ' + h.ipv6);
      meta.appendChild(makeEl('span', 'mono', addrs.join(' · ')));
      if (h.note) {
        meta.appendChild(makeEl('span', '', '· ' + h.note));
      }
      main.appendChild(meta);

      var actions = makeEl('div', 'host-actions');
      var toggle = document.createElement('input');
      toggle.type = 'checkbox';
      toggle.className = 'toggle';
      toggle.checked = Boolean(h.enabled);
      toggle.setAttribute('aria-label', '启用或停用 ' + h.domain);
      toggle.addEventListener('change', function () {
        toggleHost(h, toggle.checked);
      });

      var editBtn = makeEl('button', 'btn', '编辑');
      editBtn.type = 'button';
      editBtn.addEventListener('click', function () {
        openHostForm(h);
      });

      var delBtn = makeEl('button', 'btn ghost', '删除');
      delBtn.type = 'button';
      delBtn.addEventListener('click', function () {
        deleteHost(h);
      });

      actions.appendChild(toggle);
      actions.appendChild(editBtn);
      actions.appendChild(delBtn);

      row.appendChild(main);
      row.appendChild(actions);
      wrap.appendChild(row);
    });
  }

  function renderGuard() {
    var guard = (state.config && state.config.guard) || {};
    el('guard-enabled').checked = Boolean(guard.enabled);
    el('guard-mode').value = guard.block_mode || 'zero_ip';
    el('guard-custom').value = (guard.custom_blocks || []).join('\n');
    el('guard-allow').value = (guard.allowlist || []).join('\n');

    var grid = el('preset-grid');
    clearNode(grid);
    var presetFlags = guard.presets || {};
    (state.presets || []).forEach(function (p) {
      var label = makeEl('label', 'preset-item');
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.dataset.presetId = p.id;
      cb.checked = Boolean(presetFlags[p.id]);

      var body = makeEl('div', 'preset-body');
      body.appendChild(makeEl('span', 'preset-title', p.label + '（' + p.count + ' 项）'));
      body.appendChild(makeEl('span', 'preset-desc', p.description));

      label.appendChild(cb);
      label.appendChild(body);
      grid.appendChild(label);
    });

    updateGuardBadgeAndPauseButton();
  }

  function renderForwardsAndUpstreams() {
    var forwards = (state.config && state.config.forwards) || [];
    var upstreams = (state.config && state.config.upstreams) || [];

    el('upstream-count-badge').textContent = forwards.length + ' 条转发';
    if (state.hostUpstreamDNS) {
      el('upstream-summary').textContent =
        '优先复用宿主加密上游（' + state.hostUpstreamDNS + '）· 备用上游：' + upstreams.join('、');
    } else {
      el('upstream-summary').textContent = '默认上游：' + upstreams.join('、');
    }
    el('upstreams-text').value = upstreams.join('\n');

    var wrap = el('forwards-list');
    clearNode(wrap);
    if (forwards.length === 0) {
      wrap.appendChild(makeEl('div', 'empty', '暂未配置按后缀指定上游规则。'));
      return;
    }
    forwards.forEach(function (f) {
      var row = makeEl('div', 'forward-item');
      var main = makeEl('div', 'forward-main');
      var title = makeEl('div', 'host-title');
      title.appendChild(makeEl('span', '', '*.' + f.suffix));
      title.appendChild(makeEl('span', 'badge violet', f.upstream));
      main.appendChild(title);
      if (f.note) {
        var meta = makeEl('div', 'host-meta');
        meta.appendChild(makeEl('span', '', f.note));
        main.appendChild(meta);
      }

      var delBtn = makeEl('button', 'btn ghost', '删除');
      delBtn.type = 'button';
      delBtn.addEventListener('click', function () {
        deleteForward(f);
      });

      row.appendChild(main);
      row.appendChild(delBtn);
      wrap.appendChild(row);
    });
  }

  function renderQueries(list) {
    var wrap = el('queries-wrap');
    clearNode(wrap);
    if (!list || list.length === 0) {
      wrap.appendChild(makeEl('div', 'empty', '暂无解析记录，可在上方点击「立即测试」或用设备访问域名。'));
      return;
    }
    var table = makeEl('table', 'table');
    var thead = document.createElement('thead');
    var hr = document.createElement('tr');
    ['结果', '域名', '类型', '说明', '耗时', '时间'].forEach(function (text) {
      hr.appendChild(makeEl('th', '', text));
    });
    thead.appendChild(hr);
    table.appendChild(thead);

    var tbody = document.createElement('tbody');
    list.forEach(function (item) {
      var tr = document.createElement('tr');
      var meta = actionBadgeMeta(item.action);

      var tdStatus = document.createElement('td');
      tdStatus.appendChild(makeEl('span', meta.cls, meta.label));
      tr.appendChild(tdStatus);

      tr.appendChild(makeEl('td', 'domain-cell', item.domain));
      tr.appendChild(makeEl('td', 'mono', item.qtype));
      tr.appendChild(makeEl('td', 'detail-cell', item.detail || ''));
      tr.appendChild(makeEl('td', 'mono', String(item.latency_ms) + ' ms'));
      tr.appendChild(makeEl('td', 'mono', item.ts));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  function openHostForm(entry) {
    showInlineError('host-error', '');
    var form = el('host-form');
    form.className = 'inset form-panel';
    if (entry) {
      el('host-id').value = entry.id || '';
      el('host-domain').value = entry.domain || '';
      el('host-ipv4').value = entry.ipv4 || '';
      el('host-ipv6').value = entry.ipv6 || '';
      el('host-note').value = entry.note || '';
      el('host-enabled').checked = Boolean(entry.enabled);
      el('host-save-btn').textContent = '更新域名';
    } else {
      el('host-id').value = '';
      el('host-domain').value = '';
      el('host-ipv4').value = '';
      el('host-ipv6').value = '';
      el('host-note').value = '';
      el('host-enabled').checked = true;
      el('host-save-btn').textContent = '保存域名';
    }
    el('host-domain').focus();
    syncHeight();
  }

  function closeHostForm() {
    el('host-form').className = 'inset form-panel hidden';
    showInlineError('host-error', '');
    syncHeight();
  }

  function loadAll() {
    return Promise.all([
      apiRequest('api/config'),
      apiRequest('api/status')
    ]).then(function (pair) {
      var cfgRes = pair[0];
      var stRes = pair[1];
      state.config = cfgRes.config;
      state.presets = cfgRes.presets || [];
      state.hostUpstreamDNS = cfgRes.host_upstream_dns || stRes.host_upstream_dns || '';
      state.guardPaused = Boolean(cfgRes.guard_paused);
      state.pauseRemainingS = cfgRes.pause_remaining_s || 0;
      renderHosts();
      renderGuard();
      renderForwardsAndUpstreams();
      renderStatus(stRes);
      showToast('');
    }).catch(function (err) {
      var badge = el('status-badge');
      badge.className = 'badge red';
      badge.textContent = '未连接';
      el('listen-subtitle').textContent = '暂时无法读取插件状态';
      showToast('读取失败：' + (err && err.message ? err.message : String(err)), 'red');
    });
  }

  function refreshStatus() {
    return apiRequest('api/status').then(renderStatus).catch(function (err) {
      showToast('刷新失败：' + (err && err.message ? err.message : String(err)), 'amber');
    });
  }

  function toggleHost(entry, enabled) {
    apiRequest('api/hosts/' + encodeURIComponent(entry.id), 'PUT', {
      domain: entry.domain,
      ipv4: entry.ipv4 || '',
      ipv6: entry.ipv6 || '',
      ttl: entry.ttl || 60,
      enabled: enabled,
      note: entry.note || ''
    }).then(function () {
      showToast((enabled ? '已启用 ' : '已停用 ') + entry.domain, 'blue');
      return loadAll();
    }).catch(function (err) {
      showToast('更新失败：' + err.message, 'red');
      return loadAll();
    });
  }

  function deleteHost(entry) {
    apiRequest('api/hosts/' + encodeURIComponent(entry.id), 'DELETE').then(function () {
      showToast('已删除 ' + entry.domain, 'blue');
      return loadAll();
    }).catch(function (err) {
      showToast('删除失败：' + err.message, 'red');
    });
  }

  function deleteForward(rule) {
    apiRequest('api/forwards/' + encodeURIComponent(rule.id), 'DELETE').then(function () {
      showToast('已删除转发规则 *.' + rule.suffix, 'blue');
      return loadAll();
    }).catch(function (err) {
      showToast('删除失败：' + err.message, 'red');
    });
  }

  function bindEvents() {
    el('test-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var domain = el('test-domain').value.trim();
      var qtype = el('test-qtype').value;
      var box = el('test-result');
      var btn = el('test-btn');
      btn.disabled = true;
      apiRequest('api/test', 'POST', { domain: domain, qtype: qtype }).then(function (res) {
        clearNode(box);
        box.className = 'test-result';
        var meta = actionBadgeMeta(res.action);
        box.appendChild(makeEl('span', meta.cls, meta.label));
        box.appendChild(makeEl('span', 'mono', res.domain + ' (' + res.qtype + ')'));
        if (res.answers && res.answers.length > 0) {
          box.appendChild(makeEl('span', 'test-result-ip mono', '→ ' + res.answers.join(', ')));
        } else if (res.rcode === 'NXDOMAIN') {
          box.appendChild(makeEl('span', 'test-result-ip', '→ 域名不存在'));
        } else {
          box.appendChild(makeEl('span', 'test-result-detail', '→ 无对应地址记录'));
        }
        box.appendChild(makeEl('span', 'test-result-detail', res.detail + ' · ' + res.latency_ms + ' ms'));
        syncHeight();
      }).catch(function (err) {
        clearNode(box);
        box.className = 'test-result';
        box.appendChild(makeEl('span', 'badge red', '测试失败'));
        box.appendChild(makeEl('span', 'test-result-detail', err.message));
        syncHeight();
      }).finally(function () {
        btn.disabled = false;
      });
    });

    el('toggle-host-form-btn').addEventListener('click', function () {
      if (el('host-form').classList.contains('hidden')) {
        openHostForm(null);
      } else {
        closeHostForm();
      }
    });

    el('host-cancel-btn').addEventListener('click', closeHostForm);

    el('host-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      showInlineError('host-error', '');
      var id = el('host-id').value.trim();
      var payload = {
        domain: el('host-domain').value.trim(),
        ipv4: el('host-ipv4').value.trim(),
        ipv6: el('host-ipv6').value.trim(),
        note: el('host-note').value.trim(),
        enabled: el('host-enabled').checked
      };
      var path = id ? 'api/hosts/' + encodeURIComponent(id) : 'api/hosts';
      var method = id ? 'PUT' : 'POST';
      apiRequest(path, method, payload).then(function (saved) {
        closeHostForm();
        showToast((id ? '已更新 ' : '已添加 ') + saved.domain, 'blue');
        return loadAll();
      }).catch(function (err) {
        showInlineError('host-error', err.message);
      });
    });

    el('guard-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      showInlineError('guard-error', '');
      var presets = {};
      var boxes = el('preset-grid').querySelectorAll('input[type="checkbox"]');
      boxes.forEach(function (cb) {
        presets[cb.dataset.presetId] = cb.checked;
      });
      var payload = {
        enabled: el('guard-enabled').checked,
        block_mode: el('guard-mode').value,
        presets: presets,
        custom_blocks: linesToList(el('guard-custom').value),
        allowlist: linesToList(el('guard-allow').value)
      };
      apiRequest('api/guard', 'PUT', payload).then(function () {
        showToast('已保存家庭守护设置', 'blue');
        return loadAll();
      }).catch(function (err) {
        showInlineError('guard-error', err.message);
      });
    });

    el('guard-pause-btn').addEventListener('click', function () {
      var nextMinutes = state.guardPaused && state.pauseRemainingS > 0 ? 0 : 30;
      apiRequest('api/guard/pause', 'POST', { minutes: nextMinutes }).then(function (res) {
        state.guardPaused = Boolean(res.paused);
        state.pauseRemainingS = res.pause_remaining_s || 0;
        updateGuardBadgeAndPauseButton();
        showToast(nextMinutes === 0 ? '已恢复家庭守护' : '已临时暂停家庭守护 30 分钟', 'blue');
        syncHeight();
      }).catch(function (err) {
        showInlineError('guard-error', err.message);
      });
    });

    el('forward-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      showInlineError('fwd-error', '');
      var payload = {
        suffix: el('fwd-suffix').value.trim(),
        upstream: el('fwd-upstream').value.trim(),
        note: el('fwd-note').value.trim(),
        enabled: true
      };
      apiRequest('api/forwards', 'POST', payload).then(function (saved) {
        el('fwd-suffix').value = '';
        el('fwd-upstream').value = '';
        el('fwd-note').value = '';
        showToast('已添加转发规则 *.' + saved.suffix, 'blue');
        return loadAll();
      }).catch(function (err) {
        showInlineError('fwd-error', err.message);
      });
    });

    el('upstream-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      showInlineError('upstream-error', '');
      var list = linesToList(el('upstreams-text').value);
      apiRequest('api/upstreams', 'PUT', { upstreams: list }).then(function () {
        showToast('已更新默认上游 DNS', 'blue');
        return loadAll();
      }).catch(function (err) {
        showInlineError('upstream-error', err.message);
      });
    });

    el('refresh-btn').addEventListener('click', refreshStatus);

    el('clear-queries-btn').addEventListener('click', function () {
      apiRequest('api/queries/clear', 'POST').then(function () {
        return refreshStatus();
      }).catch(function (err) {
        showToast('清空失败：' + err.message, 'red');
      });
    });

    el('upstream-section').addEventListener('toggle', syncHeight);
  }

  function startPauseTicker() {
    if (state.pauseTimer) clearInterval(state.pauseTimer);
    state.pauseTimer = setInterval(function () {
      if (state.guardPaused && state.pauseRemainingS > 0) {
        state.pauseRemainingS -= 1;
        if (state.pauseRemainingS <= 0) {
          state.guardPaused = false;
          state.pauseRemainingS = 0;
        }
        updateGuardBadgeAndPauseButton();
      }
    }, 1000);
  }

  bindEvents();
  startPauseTicker();
  loadAll();
})();

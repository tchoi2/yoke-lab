(function() {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const NODE_W = 256;
  const NODE_H_BASE = 62;
  const NODE_H_CHIPS = 88;
  const H_GAP = 74;
  const V_GAP = 14;

  const state = {
    activeSidebar: 'sessions', // 'sessions' | 'jump'
    activeStage: 'chat',       // 'chat' | 'topology'

    // Jump sidebar state
    jumpSnapshot: null,
    jumpFilter: 'all',         // 'all' | 'waiting' | 'agents'
    jumpSearch: '',
    jumpIncludeShells: false,
    jumpCollapsedSessions: new Set(),
    jumpInitializedCollapse: false,
    jumpExpandedCaps: new Set(),
    jumpLoading: false,

    // Topology workspace state
    topoSnapshot: null,
    topoView: 'graph',         // 'graph' | 'tree'
    topoSearch: '',
    topoIncludeInferred: true,
    topoIncludeShells: true,
    topoWaitingOnly: false,
    topoAutoRefresh: false,
    topoAutoTimer: null,
    topoLoading: false,
    topoInitializedCollapse: false,
    collapsed: new Set(),
    treeCollapsed: new Set(),
    treeExpandedCaps: new Set(),
    selectedNodeId: null,

    // Graph camera & layout
    cam: { tx: 32, ty: 32, scale: 1 },
    nodePos: new Map(),        // id -> { x, y, w, h, node }
    isPanning: false,
    panStart: { x: 0, y: 0, tx: 0, ty: 0 },
  };

  // --- Pure DOM helpers (zero innerHTML for strict XSS safety) ---
  function clearEl(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, props, children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === undefined || v === null) continue;
        if (k === 'className') node.className = v;
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'title') node.title = String(v);
        else if (k === 'style' && typeof v === 'object') Object.assign(node.style, v);
        else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
        else if (k === 'dataset' && typeof v === 'object') {
          for (const [dk, dv] of Object.entries(v)) node.dataset[dk] = String(dv);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children) {
      for (const ch of (Array.isArray(children) ? children : [children])) {
        if (ch === undefined || ch === null || ch === false) continue;
        node.appendChild(typeof ch === 'string' ? document.createTextNode(ch) : ch);
      }
    }
    return node;
  }

  function svgEl(tag, attrs, children) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null) continue;
        if (k === 'text') node.textContent = String(v);
        else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
        else node.setAttribute(k, String(v));
      }
    }
    if (children) {
      for (const ch of (Array.isArray(children) ? children : [children])) {
        if (ch === undefined || ch === null || ch === false) continue;
        node.appendChild(typeof ch === 'string' ? document.createTextNode(ch) : ch);
      }
    }
    return node;
  }

  function truncate(s, max) {
    const str = String(s || '');
    return str.length > max ? str.slice(0, Math.max(1, max - 1)) + '…' : str;
  }

  function shortPath(p) {
    if (!p) return '';
    const parts = String(p).replace(/\/+$/, '').split('/').filter(Boolean);
    if (parts.length <= 2) return p;
    return '…/' + parts.slice(-2).join('/');
  }

  function kindIcon(kind) {
    switch (kind) {
      case 'namespace': return '◈';
      case 'tmux_session': return '▤';
      case 'tmux_window': return '▫';
      case 'pane': return '▸';
      case 'yoke_session': return '◆';
      case 'agent': return '✳';
      default: return '•';
    }
  }

  function statusColorVar(status) {
    switch (status) {
      case 'waiting': return 'var(--amber)';
      case 'active': return 'var(--green)';
      case 'paused': return 'var(--amber)';
      case 'idle': return 'var(--muted)';
      case 'shell': return 'var(--faint)';
      default: return 'var(--faint)';
    }
  }

  function statusBadgeClass(status) {
    switch (status) {
      case 'waiting': return 'badge amber';
      case 'active': return 'badge green';
      case 'paused': return 'badge amber';
      case 'idle': return 'badge';
      case 'shell': return 'badge topo-shell-badge';
      default: return 'badge';
    }
  }

  function formatWindowLabel(winIdx, winName) {
    const name = winName ? String(winName) : 'win';
    return `${winIdx}:${name}`;
  }

  function formatWaitingBreadcrumb(w) {
    const sess = w.tmux_session || 'tmux';
    const win = formatWindowLabel(w.window_index || 0, w.window_name || w.label);
    return `${sess} ▸ ${win}`;
  }

  function tmuxSwitchCmd(target) {
    return `tmux switch-client -t ${target}`;
  }

  let toastTimer = null;
  function showToast(msg) {
    const t = document.getElementById('topo-toast');
    if (!t) return;
    t.textContent = msg;
    t.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 1800);
  }

  async function copyCommand(text, triggerBtn) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
    } catch (_) {}
    showToast(`Copied: ${text}`);
    if (triggerBtn) {
      const prev = triggerBtn.textContent;
      triggerBtn.textContent = '✓';
      setTimeout(() => { triggerBtn.textContent = prev; }, 1100);
    }
  }

  // --- API Fetching ---
  async function fetchTopologyAPI(opts) {
    const params = new URLSearchParams();
    params.set('inferred', opts.inferred ? 'true' : 'false');
    params.set('shells', opts.shells ? 'true' : 'false');
    if (opts.refresh) params.set('refresh', '1');
    const resp = await fetch('/v1/topology?' + params.toString(), {
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json' },
    });
    if (resp.status === 401 && window.yokeEnterSignedOutState) {
      window.yokeEnterSignedOutState();
    }
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return resp.json();
  }

  function updateWaitingBadges(snap) {
    if (!snap || !snap.summary) return;
    const w = snap.summary.waiting_count || 0;
    const jumpBadge = document.getElementById('jump-waiting-badge');
    if (jumpBadge) {
      jumpBadge.textContent = String(w);
      jumpBadge.style.display = w > 0 ? 'inline-block' : 'none';
    }
    const stageBadge = document.getElementById('stage-waiting-badge');
    if (stageBadge) {
      stageBadge.textContent = String(w);
      stageBadge.style.display = w > 0 ? 'inline-block' : 'none';
    }
  }

  // --- Sidebar Tab Switching (Sessions | Jump) ---
  function setSidebarTab(tab) {
    state.activeSidebar = tab;
    const sessTab = document.getElementById('sidebar-tab-sessions');
    const jumpTab = document.getElementById('sidebar-tab-jump');
    const sessControls = document.getElementById('sessions-sidebar-controls');
    const sessList = document.getElementById('session-list');
    const jumpPane = document.getElementById('jump-pane');

    sessTab?.classList.toggle('active', tab === 'sessions');
    jumpTab?.classList.toggle('active', tab === 'jump');

    if (tab === 'jump') {
      if (sessControls) sessControls.style.display = 'none';
      if (sessList) sessList.style.display = 'none';
      if (jumpPane) jumpPane.style.display = 'flex';
      if (!state.jumpSnapshot) {
        loadJumpSnapshot(false);
      } else {
        renderJumpView();
      }
    } else {
      if (sessControls) sessControls.style.display = '';
      if (sessList) sessList.style.display = '';
      if (jumpPane) jumpPane.style.display = 'none';
    }
  }

  // --- Main Stage Switching (Chat | Topology) ---
  function setStageView(view) {
    state.activeStage = view;
    const chatBtn = document.getElementById('view-tab-chat');
    const topoBtn = document.getElementById('view-tab-topology');
    const chatWrap = document.getElementById('chat-view-container');
    const topoWrap = document.getElementById('topology-view-container');
    const chatTopMeta = document.getElementById('chat-topbar-meta');
    const chatTopActions = document.getElementById('chat-topbar-actions');
    const rightDrawer = document.getElementById('right-drawer');

    chatBtn?.classList.toggle('active', view === 'chat');
    topoBtn?.classList.toggle('active', view === 'topology');

    if (view === 'topology') {
      if (chatWrap) chatWrap.style.display = 'none';
      if (topoWrap) topoWrap.style.display = 'flex';
      if (chatTopMeta) chatTopMeta.style.display = 'none';
      if (chatTopActions) chatTopActions.style.display = 'none';
      if (rightDrawer) rightDrawer.style.display = 'none';
      if (!state.topoSnapshot) {
        loadTopoSnapshot(false, true);
      } else {
        renderTopologyWorkspace();
      }
      syncAutoRefreshTimer();
    } else {
      if (chatWrap) chatWrap.style.display = 'flex';
      if (topoWrap) topoWrap.style.display = 'none';
      if (chatTopMeta) chatTopMeta.style.display = '';
      if (chatTopActions) chatTopActions.style.display = '';
      if (rightDrawer) rightDrawer.style.display = '';
      syncAutoRefreshTimer();
    }
  }

  // --- Jump Tab Data & Rendering ---
  async function loadJumpSnapshot(refresh) {
    if (state.jumpLoading) return;
    state.jumpLoading = true;
    const listEl = document.getElementById('jump-list');
    if (listEl && !state.jumpSnapshot) {
      clearEl(listEl);
      listEl.appendChild(el('div', { className: 'jump-empty', text: 'Loading live panes…' }));
    }
    try {
      const snap = await fetchTopologyAPI({
        inferred: false,
        shells: state.jumpIncludeShells,
        refresh: Boolean(refresh),
      });
      state.jumpSnapshot = snap;
      updateWaitingBadges(snap);
      renderJumpView();
    } catch (err) {
      if (listEl) {
        clearEl(listEl);
        listEl.appendChild(el('div', { className: 'jump-empty', text: 'Failed to load topology: ' + err.message }));
      }
    } finally {
      state.jumpLoading = false;
    }
  }

  function matchesJumpSearch(node, q) {
    if (!q) return true;
    const hay = [
      node.label,
      node.tmux_session,
      node.tmux_window,
      node.tmux_target,
      node.harness,
      node.role,
      node.command,
      node.cwd,
      node.repo_root,
      node.worktree_branch,
      node.waiting_for,
      node.agent_id,
      node.session_id,
    ].filter(Boolean).join(' ').toLowerCase();
    return hay.includes(q);
  }

  function renderJumpView() {
    const snap = state.jumpSnapshot;
    const attnEl = document.getElementById('jump-attention-strip');
    const listEl = document.getElementById('jump-list');
    if (!listEl || !attnEl) return;

    clearEl(attnEl);
    clearEl(listEl);

    if (!snap || !Array.isArray(snap.nodes)) {
      listEl.appendChild(el('div', { className: 'jump-empty', text: 'No snapshot loaded.' }));
      return;
    }

    const q = state.jumpSearch.trim().toLowerCase();
    const leafNodes = snap.nodes.filter(n => n.kind === 'pane' || n.kind === 'agent' || n.kind === 'yoke_session');

    // 1. Needs Attention strip at top of Jump tab listing EVERY waiting pane in server priority order!
    const waitingItems = leafNodes.filter(n => n.status === 'waiting' && matchesJumpSearch(n, q));

    if (waitingItems.length > 0) {
      attnEl.style.display = 'flex';
      const hdr = el('div', { className: 'jump-attn-header' }, [
        el('span', { text: '⚠ Needs Attention' }),
        el('span', { className: 'badge amber', text: String(waitingItems.length) }),
      ]);
      attnEl.appendChild(hdr);

      for (const w of waitingItems) {
        const breadcrumb = w.tmux_session
          ? `${w.tmux_session} ▸ ${formatWindowLabel(w.tmux_window_index || 0, w.tmux_window || w.label)}`
          : (w.label || w.id);
        const reason = w.waiting_for ? `waiting: ${w.waiting_for}` : 'waiting';

        const actions = [];
        if (w.tmux_target) {
          actions.push(el('button', {
            type: 'button',
            className: 'jump-mini-btn',
            title: `Copy: ${tmuxSwitchCmd(w.tmux_target)}`,
            text: '⧉ Copy',
            onClick: (ev) => {
              ev.stopPropagation();
              copyCommand(tmuxSwitchCmd(w.tmux_target), ev.currentTarget);
            },
          }));
        }
        actions.push(el('button', {
          type: 'button',
          className: 'jump-mini-btn',
          title: 'Locate in Topology view',
          text: '◎',
          onClick: (ev) => {
            ev.stopPropagation();
            focusNodeInTopology(w.id);
          },
        }));

        const row = el('div', {
          className: 'jump-attn-item',
          onClick: () => {
            if (w.tmux_target) copyCommand(tmuxSwitchCmd(w.tmux_target));
            focusNodeInTopology(w.id);
          },
        }, [
          el('div', { className: 'jump-attn-top' }, [
            el('span', { className: 'jump-attn-crumb', text: breadcrumb, title: breadcrumb }),
            w.tmux_target ? el('code', { className: 'jump-pane-id', text: w.tmux_target }) : null,
          ]),
          el('div', { className: 'jump-attn-bottom' }, [
            el('span', { className: 'badge amber', text: truncate(reason, 28), title: reason }),
            el('div', { className: 'jump-actions' }, actions),
          ]),
        ]);
        attnEl.appendChild(row);
      }
    } else {
      attnEl.style.display = 'none';
    }

    // 2. Apply filter pills (All | Waiting | Agents) + search.
    const filtered = leafNodes.filter(n => {
      if (!matchesJumpSearch(n, q)) return false;
      if (state.jumpFilter === 'waiting') return n.status === 'waiting';
      if (state.jumpFilter === 'agents') {
        return Boolean(n.harness || n.agent_id || n.kind === 'agent' || n.kind === 'yoke_session');
      }
      return true;
    });

    if (filtered.length === 0) {
      listEl.appendChild(el('div', {
        className: 'jump-empty',
        text: snap.tmux_available ? 'No matching panes.' : 'tmux unavailable · no matching sessions.',
      }));
      return;
    }

    // 3. Group panes by tmux session (preserving server priority ordering from snap.nodes!).
    const groups = new Map();
    // Seed tmux sessions first in server priority order so session ordering matches Priority ranker.
    for (const n of snap.nodes) {
      if (n.kind === 'tmux_session' && n.tmux_session && !groups.has(n.tmux_session)) {
        groups.set(n.tmux_session, { key: n.tmux_session, isTmux: true, items: [], waitingCount: 0, activeCount: 0, priority: n.priority || 0 });
      }
    }
    for (const n of filtered) {
      const key = n.tmux_session || (n.kind === 'yoke_session' ? 'YOKE Sessions' : 'External Sessions');
      if (!groups.has(key)) {
        groups.set(key, { key, isTmux: Boolean(n.tmux_session), items: [], waitingCount: 0, activeCount: 0, priority: n.priority || 0 });
      }
      const g = groups.get(key);
      g.items.push(n);
      if (n.status === 'waiting') g.waitingCount++;
      else if (n.status === 'active') g.activeCount++;
    }

    const sortedGroups = Array.from(groups.values()).filter(g => g.items.length > 0);
    // Order flat Jump session groups by their own top pane priority (server-computed),
    // so parent sessions with no direct waiting panes don't outrank sessions that directly need attention.
    sortedGroups.sort((a, b) => {
      const pa = (a.items[0] && a.items[0].priority) || 0;
      const pb = (b.items[0] && b.items[0].priority) || 0;
      if (pa !== pb) return pb - pa;
      if (a.waitingCount !== b.waitingCount) return b.waitingCount - a.waitingCount;
      if (a.activeCount !== b.activeCount) return b.activeCount - a.activeCount;
      return a.key.localeCompare(b.key);
    });

    // On large hosts (>6 sessions), start non-waiting sessions collapsed for scannability.
    if (!state.jumpInitializedCollapse && sortedGroups.length > 0) {
      state.jumpInitializedCollapse = true;
      if (sortedGroups.length > 6) {
        for (const g of sortedGroups) {
          if (g.waitingCount === 0) {
            state.jumpCollapsedSessions.add(g.key);
          }
        }
      }
    }

    for (const g of sortedGroups) {
      const isCollapsed = !q && state.jumpCollapsedSessions.has(g.key);
      // In the flat Jump sidebar, scope waiting-window chips strictly to this session's own items
      // (already sorted by canonical server priority) so child sessions' windows aren't duplicated on parent headers.
      const waitWins = g.items.filter(x => x.status === 'waiting').map(x => ({
        node_id: x.id,
        tmux_session: x.tmux_session,
        window_index: x.tmux_window_index || 0,
        window_name: x.tmux_window || x.label,
        tmux_target: x.tmux_target,
        waiting_for: x.waiting_for,
      }));

      const groupHeader = el('div', {
        className: 'jump-group-header',
        onClick: () => {
          if (state.jumpCollapsedSessions.has(g.key)) state.jumpCollapsedSessions.delete(g.key);
          else state.jumpCollapsedSessions.add(g.key);
          renderJumpView();
        },
      }, [
        el('div', { className: 'jump-group-row1' }, [
          el('span', { className: 'jump-group-title', title: g.key }, [
            el('span', { className: 'jump-twisty', text: isCollapsed ? '▸' : '▾' }),
            el('span', { text: g.key }),
          ]),
          el('div', { className: 'jump-group-counts' }, [
            g.waitingCount > 0 ? el('span', { className: 'badge amber', text: `${g.waitingCount} wait` }) : null,
            el('span', { className: 'badge', text: String(g.items.length) }),
          ]),
        ]),
      ]);

      // Inline clickable waiting-window chips directly on session header!
      if (waitWins.length > 0) {
        const chipsWrap = el('div', { className: 'ww-chips-row' });
        const top = waitWins.slice(0, 3);
        for (const ww of top) {
          const chipLabel = `⚠ ${formatWindowLabel(ww.window_index || 0, ww.window_name || ww.label)}`;
          const tip = `${formatWaitingBreadcrumb(ww)}${ww.tmux_target ? ' (' + ww.tmux_target + ')' : ''}${ww.waiting_for ? ' — ' + ww.waiting_for : ''}\nClick to locate & copy switch-client`;
          chipsWrap.appendChild(el('button', {
            type: 'button',
            className: 'ww-chip',
            title: tip,
            text: truncate(chipLabel, 24),
            onClick: (ev) => {
              ev.stopPropagation();
              if (ww.tmux_target) copyCommand(tmuxSwitchCmd(ww.tmux_target));
              if (ww.node_id) focusNodeInTopology(ww.node_id);
            },
          }));
        }
        const extra = Math.max(0, waitWins.length - top.length);
        if (extra > 0) {
          chipsWrap.appendChild(el('span', { className: 'ww-chip-more', text: `+${extra} more` }));
        }
        groupHeader.appendChild(chipsWrap);
      }

      listEl.appendChild(groupHeader);

      if (isCollapsed) continue;

      // Priority-ordered window cap inside expanded session: max(8, waitingCount), bypassed during search.
      const capLimit = Math.max(8, g.waitingCount);
      const capExpanded = Boolean(q) || state.jumpExpandedCaps.has(g.key);
      const shownItems = capExpanded ? g.items : g.items.slice(0, capLimit);
      const hiddenCount = g.items.length - shownItems.length;

      for (const n of shownItems) {
        const dotCls = n.status === 'waiting' ? 'dot paused' : n.status === 'active' ? 'dot running' : 'dot';
        const statusText = n.status === 'waiting' && n.waiting_for
          ? `waiting: ${n.waiting_for}`
          : n.status;

        const metaParts = [];
        if (n.tmux_window || n.tmux_session) {
          metaParts.push(formatWindowLabel(n.tmux_window_index || 0, n.tmux_window || 'win'));
        }
        if (n.harness) metaParts.push(n.harness);
        else if (n.command) metaParts.push(n.command);
        if (n.worktree_branch) metaParts.push('🌿 ' + n.worktree_branch);
        else if (n.cwd) metaParts.push(shortPath(n.cwd));

        const actionBtns = [];
        if (n.tmux_target) {
          actionBtns.push(el('button', {
            type: 'button',
            className: 'jump-mini-btn',
            title: `Copy: ${tmuxSwitchCmd(n.tmux_target)}`,
            text: '⧉',
            onClick: (ev) => {
              ev.stopPropagation();
              copyCommand(tmuxSwitchCmd(n.tmux_target), ev.currentTarget);
            },
          }));
        }
        if (n.kind === 'yoke_session' && n.session_id) {
          actionBtns.push(el('a', {
            href: '/?session=' + encodeURIComponent(n.session_id),
            className: 'jump-mini-btn',
            title: 'Open in Chat',
            text: '↗',
            onClick: (ev) => ev.stopPropagation(),
          }));
        }
        actionBtns.push(el('button', {
          type: 'button',
          className: 'jump-mini-btn',
          title: 'Focus in Topology',
          text: '◎',
          onClick: (ev) => {
            ev.stopPropagation();
            focusNodeInTopology(n.id);
          },
        }));

        const item = el('div', {
          className: 'jump-item' + (n.status === 'waiting' ? ' is-waiting' : ''),
          onClick: () => focusNodeInTopology(n.id),
        }, [
          el('div', { className: 'jump-item-row1' }, [
            el('div', { className: 'jump-item-title' }, [
              el('span', { className: dotCls }),
              el('span', { className: 'jump-item-label', text: n.label || n.id, title: n.label || n.id }),
            ]),
            el('div', { className: 'jump-actions' }, actionBtns),
          ]),
          el('div', { className: 'jump-item-row2' }, [
            el('span', { className: statusBadgeClass(n.status), text: truncate(statusText, 24), title: statusText }),
            n.tmux_target ? el('code', { className: 'jump-pane-id', text: n.tmux_target }) : null,
            n.role ? el('span', { className: 'badge topo-role-badge', text: n.role }) : null,
          ]),
          metaParts.length > 0 ? el('div', { className: 'jump-item-meta', text: metaParts.join(' · '), title: n.cwd || '' }) : null,
        ]);
        listEl.appendChild(item);
      }

      if (hiddenCount > 0) {
        listEl.appendChild(el('button', {
          type: 'button',
          className: 'jump-cap-btn',
          text: `Show ${hiddenCount} more ${hiddenCount === 1 ? 'window' : 'windows'}`,
          onClick: () => {
            state.jumpExpandedCaps.add(g.key);
            renderJumpView();
          },
        }));
      } else if (!q && g.items.length > capLimit && state.jumpExpandedCaps.has(g.key)) {
        listEl.appendChild(el('button', {
          type: 'button',
          className: 'jump-cap-btn',
          text: 'Show fewer windows',
          onClick: () => {
            state.jumpExpandedCaps.delete(g.key);
            renderJumpView();
          },
        }));
      }
    }
  }

  // --- Topology Workspace Data & Collapse Management ---
  async function loadTopoSnapshot(refresh, fitAfter) {
    if (state.topoLoading) return;
    state.topoLoading = true;
    const refreshBtn = document.getElementById('topo-refresh-btn');
    if (refreshBtn) refreshBtn.disabled = true;
    try {
      const snap = await fetchTopologyAPI({
        inferred: state.topoIncludeInferred,
        shells: state.topoIncludeShells,
        refresh: Boolean(refresh),
      });
      state.topoSnapshot = snap;
      updateWaitingBadges(snap);
      if (!state.topoInitializedCollapse) {
        applySmartCollapse(snap);
        state.topoInitializedCollapse = true;
      }
      renderTopologyWorkspace();
      if (fitAfter && state.topoView === 'graph') {
        requestAnimationFrame(() => fitGraphView());
      }
    } catch (err) {
      showToast('Topology refresh failed: ' + err.message);
    } finally {
      state.topoLoading = false;
      if (refreshBtn) refreshBtn.disabled = false;
    }
  }

  function buildTreeIndex(snap) {
    const byId = new Map();
    const children = new Map();
    const roots = [];
    for (const n of snap.nodes) {
      byId.set(n.id, n);
      children.set(n.id, []);
    }
    for (const n of snap.nodes) {
      if (n.parent_id && byId.has(n.parent_id)) {
        children.get(n.parent_id).push(n);
      } else {
        roots.push(n);
      }
    }
    // snap.nodes is already pre-sorted by server-side canonical SortNodesByPriority,
    // so roots and children arrays preserve exact server priority ordering!

    // Compute descendant pane count per node.
    const paneCount = new Map();
    const countPanes = (id) => {
      if (paneCount.has(id)) return paneCount.get(id);
      const n = byId.get(id);
      if (!n) return 0;
      const kids = children.get(id) || [];
      if (kids.length === 0) {
        const v = (n.kind === 'pane' || n.kind === 'agent' || n.kind === 'yoke_session') ? 1 : 0;
        paneCount.set(id, v);
        return v;
      }
      let sum = 0;
      for (const ch of kids) sum += countPanes(ch.id);
      paneCount.set(id, sum);
      return sum;
    };
    for (const n of snap.nodes) countPanes(n.id);

    return { byId, children, roots, paneCount };
  }

  function applySmartCollapse(snap) {
    state.collapsed.clear();
    state.treeCollapsed.clear();
    if (!snap || !Array.isArray(snap.nodes)) return;
    const totalPanes = (snap.summary && snap.summary.panes) || 0;
    if (totalPanes <= 40 && snap.nodes.length <= 60) {
      return; // Small/medium graph: expand everything!
    }
    const idx = buildTreeIndex(snap);
    for (const n of snap.nodes) {
      const kids = idx.children.get(n.id) || [];
      if (kids.length === 0) continue;
      if (n.kind === 'tmux_session') {
        const descPanes = idx.paneCount.get(n.id) || 0;
        if (n.waiting_children === 0 && (descPanes > 4 || n.active_children === 0)) {
          state.collapsed.add(n.id);
          state.treeCollapsed.add(n.id);
        }
      } else if (n.kind === 'namespace') {
        if (n.waiting_children === 0 && kids.length > 8) {
          state.collapsed.add(n.id);
          state.treeCollapsed.add(n.id);
        }
      } else if (n.kind === 'tmux_window') {
        if (n.waiting_children === 0 && kids.length > 4) {
          state.collapsed.add(n.id);
          state.treeCollapsed.add(n.id);
        }
      }
    }
  }

  function computeKeepSet(snap, idx) {
    const q = state.topoSearch.trim().toLowerCase();
    const filterActive = Boolean(q) || state.topoWaitingOnly;
    if (!filterActive) return { keep: null, forceExpand: new Set() };

    const keep = new Set();
    const forceExpand = new Set();

    const addAncestors = (id) => {
      let cur = idx.byId.get(id);
      while (cur && cur.parent_id && idx.byId.has(cur.parent_id)) {
        keep.add(cur.parent_id);
        forceExpand.add(cur.parent_id);
        cur = idx.byId.get(cur.parent_id);
      }
    };
    const addDescendants = (id) => {
      for (const ch of (idx.children.get(id) || [])) {
        keep.add(ch.id);
        addDescendants(ch.id);
      }
    };

    for (const n of snap.nodes) {
      const okSearch = !q || matchesJumpSearch(n, q);
      const okWait = !state.topoWaitingOnly || n.status === 'waiting';
      if (okSearch && okWait) {
        keep.add(n.id);
        addAncestors(n.id);
        if (q && !state.topoWaitingOnly && (n.kind === 'namespace' || n.kind === 'tmux_session' || n.kind === 'tmux_window')) {
          addDescendants(n.id);
        }
      }
    }
    return { keep, forceExpand };
  }

  function expandAncestorsForNode(nodeId) {
    const snap = state.topoSnapshot;
    if (!snap) return;
    const byId = new Map(snap.nodes.map(n => [n.id, n]));
    let cur = byId.get(nodeId);
    while (cur && cur.parent_id && byId.has(cur.parent_id)) {
      state.collapsed.delete(cur.parent_id);
      state.treeCollapsed.delete(cur.parent_id);
      cur = byId.get(cur.parent_id);
    }
  }

  async function focusNodeInTopology(nodeId) {
    state.selectedNodeId = nodeId;
    if (state.activeStage !== 'topology') {
      setStageView('topology');
    }
    if (!state.topoSnapshot) {
      await loadTopoSnapshot(false, false);
    }
    // If node is hidden because plain shells are off, enable shells so we can find it.
    if (state.topoSnapshot && !state.topoSnapshot.nodes.some(n => n.id === nodeId) && !state.topoIncludeShells) {
      state.topoIncludeShells = true;
      const shCb = document.getElementById('topo-opt-shells');
      if (shCb) shCb.checked = true;
      await loadTopoSnapshot(false, false);
    }
    expandAncestorsForNode(nodeId);
    renderTopologyWorkspace();
    if (state.topoView === 'graph') {
      requestAnimationFrame(() => centerOnNode(nodeId));
    } else {
      const row = document.querySelector(`tr[data-node-id="${CSS.escape(nodeId)}"]`);
      row?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }

  function syncAutoRefreshTimer() {
    if (state.topoAutoTimer) {
      clearInterval(state.topoAutoTimer);
      state.topoAutoTimer = null;
    }
    if (window.yokeSignedOut) {
      return;
    }
    if (state.topoAutoRefresh && state.activeStage === 'topology') {
      state.topoAutoTimer = setInterval(() => {
        if (window.yokeSignedOut) {
          clearInterval(state.topoAutoTimer);
          state.topoAutoTimer = null;
          return;
        }
        if (state.activeStage === 'topology' && !document.hidden) {
          loadTopoSnapshot(true, false);
        }
      }, 10000);
    }
  }

  document.body.addEventListener('yoke:signedOut', () => {
    state.topoAutoRefresh = false;
    syncAutoRefreshTimer();
  });

  // --- Topology Workspace Rendering ---
  function renderTopologyWorkspace() {
    const snap = state.topoSnapshot;
    if (!snap) return;

    renderSummaryPills(snap);
    renderTmuxBanner(snap);
    renderTopoAttentionBanner(snap);

    const graphWrap = document.getElementById('topo-graph-wrap');
    const treeWrap = document.getElementById('topo-tree-wrap');
    const fitBtn = document.getElementById('topo-fit-btn');
    const graphTab = document.getElementById('topo-view-graph');
    const treeTab = document.getElementById('topo-view-tree');

    graphTab?.classList.toggle('active', state.topoView === 'graph');
    treeTab?.classList.toggle('active', state.topoView === 'tree');

    if (state.topoView === 'graph') {
      if (graphWrap) graphWrap.style.display = 'block';
      if (treeWrap) treeWrap.style.display = 'none';
      if (fitBtn) fitBtn.style.display = '';
      renderGraphSVG(snap);
    } else {
      if (graphWrap) graphWrap.style.display = 'none';
      if (treeWrap) treeWrap.style.display = 'block';
      if (fitBtn) fitBtn.style.display = 'none';
      renderTreeTable(snap);
    }

    renderInspector(snap);
  }

  function renderSummaryPills(snap) {
    const host = document.getElementById('topo-summary-pills');
    if (!host) return;
    clearEl(host);
    const s = snap.summary || {};
    const mkPill = (label, val, extraCls) => el('span', { className: 'topo-pill ' + (extraCls || '') }, [
      el('span', { className: 'topo-pill-k', text: label }),
      el('strong', { text: String(val || 0) }),
    ]);
    host.appendChild(mkPill('Sessions', s.tmux_sessions));
    host.appendChild(mkPill('Windows', s.tmux_windows));
    host.appendChild(mkPill('Panes', s.panes));
    if (s.yoke_sessions > 0 || s.agents > 0) {
      host.appendChild(mkPill('Agents', s.agents));
    }
    host.appendChild(mkPill('Waiting', s.waiting_count, s.waiting_count > 0 ? 'amber' : ''));
    host.appendChild(mkPill('Active', s.active_count, s.active_count > 0 ? 'green' : ''));
    host.appendChild(mkPill('Edges', `${s.exact_edges || 0}+${s.inferred_edges || 0}`));
  }

  function renderTmuxBanner(snap) {
    const banner = document.getElementById('topo-tmux-banner');
    if (!banner) return;
    clearEl(banner);
    if (snap.tmux_available) {
      banner.style.display = 'none';
      return;
    }
    banner.style.display = 'flex';
    banner.appendChild(el('strong', { text: 'tmux unavailable' }));
    banner.appendChild(el('span', {
      text: snap.tmux_error
        ? ` — showing yoke sessions & agents only (${snap.tmux_error})`
        : ' — showing yoke sessions & agents only',
    }));
  }

  function renderTopoAttentionBanner(snap) {
    const strip = document.getElementById('topo-attention-banner');
    if (!strip) return;
    clearEl(strip);

    // snap.nodes is already server-sorted by canonical Priority (permission prompt > input needed > other waiting).
    const waiting = (snap.nodes || []).filter(n =>
      (n.kind === 'pane' || n.kind === 'agent' || n.kind === 'yoke_session') && n.status === 'waiting'
    );

    if (waiting.length === 0) {
      strip.style.display = 'none';
      return;
    }
    strip.style.display = 'flex';
    strip.appendChild(el('span', { className: 'topo-attn-label', text: `⚠ Waiting (${waiting.length}):` }));
    const chips = el('div', { className: 'topo-attn-chips' });
    for (const w of waiting) {
      const crumb = w.tmux_session
        ? `${w.tmux_session} ▸ ${formatWindowLabel(w.tmux_window_index || 0, w.tmux_window || w.label)}`
        : (w.label || w.id);
      const reason = w.waiting_for ? ` · ${w.waiting_for}` : '';
      const chip = el('button', {
        type: 'button',
        className: 'ww-chip topo-attn-chip',
        title: `${crumb}${w.tmux_target ? ' (' + w.tmux_target + ')' : ''}${reason}\nClick to locate & copy switch-client`,
        onClick: () => {
          if (w.tmux_target) copyCommand(tmuxSwitchCmd(w.tmux_target));
          focusNodeInTopology(w.id);
        },
      }, [
        el('span', { text: crumb }),
        w.tmux_target ? el('code', { className: 'ww-chip-code', text: w.tmux_target }) : null,
        w.waiting_for ? el('span', { className: 'ww-chip-reason', text: truncate(w.waiting_for, 22) }) : null,
      ]);
      chips.appendChild(chip);
    }
    strip.appendChild(chips);
  }

  // --- SVG Hierarchical DAG/Tree Graph Renderer ---
  function renderGraphSVG(snap) {
    const edgesLayer = document.getElementById('topo-edges');
    const nodesLayer = document.getElementById('topo-nodes');
    const emptyMsg = document.getElementById('topo-graph-empty');
    if (!edgesLayer || !nodesLayer) return;

    clearEl(edgesLayer);
    clearEl(nodesLayer);
    state.nodePos.clear();

    const idx = buildTreeIndex(snap);
    const { keep, forceExpand } = computeKeepSet(snap, idx);

    const isNodeCollapsed = (id) => {
      if (forceExpand.has(id)) return false;
      return state.collapsed.has(id);
    };

    const visibleKids = (id) => {
      if (isNodeCollapsed(id)) return [];
      const kids = idx.children.get(id) || [];
      if (!keep) return kids;
      return kids.filter(k => keep.has(k.id));
    };

    const visibleRoots = keep ? idx.roots.filter(r => keep.has(r.id)) : idx.roots;

    if (emptyMsg) {
      emptyMsg.style.display = visibleRoots.length === 0 ? 'flex' : 'none';
    }
    if (visibleRoots.length === 0) return;

    const hasCollapsedWaitingChips = (n) => {
      return isNodeCollapsed(n.id) &&
        (n.kind === 'tmux_session' || n.kind === 'namespace') &&
        Array.isArray(n.waiting_windows) && n.waiting_windows.length > 0;
    };

    const cardHeight = (n) => (hasCollapsedWaitingChips(n) ? NODE_H_CHIPS : NODE_H_BASE);

    // Tidy left-to-right tree layout: compute subtree heights & assign (x, y).
    const pos = new Map();
    const laidOut = new Set();
    let cursorY = 24;

    const layoutNode = (n, depth) => {
      if (laidOut.has(n.id)) return pos.get(n.id);
      laidOut.add(n.id);
      const h = cardHeight(n);
      const x = 24 + depth * (NODE_W + H_GAP);
      const kids = visibleKids(n.id);

      if (kids.length === 0) {
        const y = cursorY;
        cursorY += h + V_GAP;
        const p = { x, y, w: NODE_W, h, depth, node: n };
        pos.set(n.id, p);
        return p;
      }

      const startY = cursorY;
      const childPositions = [];
      for (const ch of kids) {
        childPositions.push(layoutNode(ch, depth + 1));
      }
      const firstC = childPositions[0];
      const lastC = childPositions[childPositions.length - 1];
      const midY = (firstC.y + firstC.h / 2 + lastC.y + lastC.h / 2) / 2 - h / 2;
      const y = Math.max(startY, midY);
      if (y + h + V_GAP > cursorY) {
        cursorY = y + h + V_GAP;
      }
      const p = { x, y, w: NODE_W, h, depth, node: n };
      pos.set(n.id, p);
      return p;
    };

    for (const r of visibleRoots) {
      layoutNode(r, 0);
      cursorY += 16; // extra breathing room between top-level trees
    }

    state.nodePos = pos;

    // Resolve any node ID up to its nearest visible ancestor in `pos`.
    const resolveVisible = (id) => {
      let cur = id;
      const seen = new Set();
      while (cur && !seen.has(cur)) {
        if (pos.has(cur)) return cur;
        seen.add(cur);
        const n = idx.byId.get(cur);
        cur = n ? n.parent_id : '';
      }
      return null;
    };

    const selected = state.selectedNodeId;

    // 1. Render structural containment edges (smooth left-to-right cubic beziers).
    for (const [id, p] of pos.entries()) {
      const parentId = p.node.parent_id;
      if (!parentId || !pos.has(parentId)) continue;
      const pp = pos.get(parentId);
      const x1 = pp.x + pp.w;
      const y1 = pp.y + pp.h / 2;
      const x2 = p.x;
      const y2 = p.y + p.h / 2;
      const mx = (x1 + x2) / 2;
      const d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
      const isIncident = selected && (selected === parentId || selected === id);
      edgesLayer.appendChild(svgEl('path', {
        d,
        class: 'topo-edge edge-contains' + (isIncident ? ' incident' : ''),
      }));
    }

    // 2. Render non-contains dependency edges (explicit_parent, role_hub, shared_repo),
    // projecting hidden endpoints to nearest collapsed visible ancestor & deduplicating.
    const aggCross = new Map();
    for (const e of (snap.edges || [])) {
      if (e.kind === 'contains') continue;
      if (!state.topoIncludeInferred && e.confidence === 'inferred') continue;
      const vf = resolveVisible(e.from);
      const vt = resolveVisible(e.to);
      if (!vf || !vt || vf === vt) continue;
      const key = `${vf}->${vt}:${e.kind}`;
      if (!aggCross.has(key)) {
        aggCross.set(key, {
          from: vf,
          to: vt,
          kind: e.kind,
          confidence: e.confidence,
          reasons: e.reason ? [e.reason] : [],
          count: 1,
        });
      } else {
        const entry = aggCross.get(key);
        entry.count++;
        if (e.reason && entry.reasons.length < 3 && !entry.reasons.includes(e.reason)) {
          entry.reasons.push(e.reason);
        }
      }
    }

    for (const ce of aggCross.values()) {
      const pf = pos.get(ce.from);
      const pt = pos.get(ce.to);
      if (!pf || !pt) continue;

      let d;
      if (Math.abs(pf.x - pt.x) < 1) {
        // Same column: arc cleanly outside the right side so cards are never crossed.
        const x1 = pf.x + pf.w;
        const y1 = pf.y + pf.h * 0.35;
        const x2 = pt.x + pt.w;
        const y2 = pt.y + pt.h * 0.65;
        const arc = Math.min(130, 34 + Math.abs(y2 - y1) * 0.16);
        d = `M ${x1} ${y1} C ${x1 + arc} ${y1}, ${x2 + arc} ${y2}, ${x2} ${y2}`;
      } else if (pf.x < pt.x) {
        const x1 = pf.x + pf.w;
        const y1 = pf.y + pf.h * 0.5;
        const x2 = pt.x;
        const y2 = pt.y + pt.h * 0.5;
        const dx = Math.max(40, (x2 - x1) * 0.45);
        d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      } else {
        // Right-to-left (e.g. parent session hub pane -> child session card).
        const x1 = pf.x;
        const y1 = pf.y + pf.h * 0.5;
        const x2 = pt.x + pt.w;
        const y2 = pt.y + pt.h * 0.5;
        const dx = Math.max(40, (x1 - x2) * 0.45);
        d = `M ${x1} ${y1} C ${x1 - dx} ${y1}, ${x2 + dx} ${y2}, ${x2} ${y2}`;
      }

      const isIncident = selected && (selected === ce.from || selected === ce.to);
      const isDim = selected && !isIncident;
      const markerId = ce.kind === 'explicit_parent' ? 'url(#arrow-parent)'
        : ce.kind === 'role_hub' ? 'url(#arrow-role)'
        : 'url(#arrow-repo)';

      const edgeGroup = svgEl('g', { class: 'topo-cross-edge-g' });
      const visPath = svgEl('path', {
        d,
        class: `topo-edge edge-${ce.kind}` + (isIncident ? ' incident' : '') + (isDim ? ' dimmed' : ''),
        'marker-end': markerId,
      });
      const hitPath = svgEl('path', {
        d,
        class: 'topo-edge-hit',
        onMouseenter: (ev) => {
          visPath.classList.add('hovered');
          showEdgeTooltip(ev, ce, pf.node, pt.node);
        },
        onMousemove: (ev) => moveEdgeTooltip(ev),
        onMouseleave: () => {
          visPath.classList.remove('hovered');
          hideEdgeTooltip();
        },
      });
      edgeGroup.appendChild(visPath);
      edgeGroup.appendChild(hitPath);
      edgesLayer.appendChild(edgeGroup);
    }

    // 3. Render node cards.
    for (const [id, p] of pos.entries()) {
      const n = p.node;
      const allKids = idx.children.get(id) || [];
      const hasChildren = allKids.length > 0;
      const collapsed = isNodeCollapsed(id);
      const isSel = selected === id;
      const descPanes = idx.paneCount.get(id) || 0;

      const g = svgEl('g', {
        class: `topo-node kind-${n.kind} status-${n.status}` + (isSel ? ' selected' : ''),
        transform: `translate(${p.x}, ${p.y})`,
        onClick: (ev) => {
          ev.stopPropagation();
          state.selectedNodeId = id;
          renderTopologyWorkspace();
        },
      });

      // Subtle amber outer glow for waiting nodes.
      if (n.status === 'waiting') {
        g.appendChild(svgEl('rect', {
          x: -3, y: -3, width: p.w + 6, height: p.h + 6, rx: 13,
          class: 'topo-node-glow',
        }));
      }

      // Main card background.
      g.appendChild(svgEl('rect', {
        x: 0, y: 0, width: p.w, height: p.h, rx: 10,
        class: 'topo-node-card',
      }));

      // Left status stripe.
      g.appendChild(svgEl('rect', {
        x: 0, y: 0, width: 5, height: p.h, rx: 3,
        fill: statusColorVar(n.status),
      }));

      // Line 1: Icon + Label (+ role pill on right).
      const labelMax = n.role ? 20 : 28;
      g.appendChild(svgEl('text', {
        x: 13, y: 22,
        class: 'topo-node-title',
        text: `${kindIcon(n.kind)} ${truncate(n.label || n.id, labelMax)}`,
      }));

      if (n.role) {
        const rw = Math.min(68, n.role.length * 6.2 + 12);
        const rx = p.w - rw - (hasChildren ? 24 : 8);
        g.appendChild(svgEl('rect', {
          x: rx, y: 9, width: rw, height: 17, rx: 8,
          class: 'topo-svg-role-bg',
        }));
        g.appendChild(svgEl('text', {
          x: rx + rw / 2, y: 20.5,
          'text-anchor': 'middle',
          class: 'topo-svg-role-txt',
          text: truncate(n.role, 11),
        }));
      }

      // Line 2: Subtext (status / harness / %pane / count badges).
      const subParts = [];
      if (n.kind === 'pane' || n.kind === 'agent' || n.kind === 'yoke_session') {
        if (n.tmux_target) subParts.push(n.tmux_target);
        if (n.harness) subParts.push(n.harness);
        else if (n.command) subParts.push(n.command);
        if (n.status === 'waiting' && n.waiting_for) subParts.push('⚠ ' + n.waiting_for);
        else if (n.worktree_branch) subParts.push('🌿 ' + n.worktree_branch);
        else subParts.push(n.status);
      } else {
        if (n.waiting_children > 0) subParts.push(`⚠ ${n.waiting_children} waiting`);
        if (n.active_children > 0) subParts.push(`${n.active_children} active`);
        if (descPanes > 0) subParts.push(`${descPanes} ${descPanes === 1 ? 'pane' : 'panes'}`);
        else subParts.push(`${n.child_count} items`);
      }

      g.appendChild(svgEl('text', {
        x: 13, y: 44,
        class: 'topo-node-sub' + (n.status === 'waiting' ? ' waiting' : ''),
        text: truncate(subParts.join(' · '), 36),
      }));

      // Inline clickable waiting-window chips on collapsed session/namespace cards!
      if (hasCollapsedWaitingChips(n)) {
        const top = n.waiting_windows.slice(0, 2);
        let cx = 12;
        const cy = 56;
        for (const ww of top) {
          const wLabel = `⚠ ${truncate(formatWindowLabel(ww.window_index || 0, ww.window_name || ww.label), 14)}`;
          const chipW = Math.min(104, Math.max(54, wLabel.length * 5.8 + 10));
          if (cx + chipW > p.w - 38) break;
          const chipG = svgEl('g', {
            class: 'topo-ww-chip',
            onClick: (ev) => {
              ev.stopPropagation();
              if (ww.tmux_target) copyCommand(tmuxSwitchCmd(ww.tmux_target));
              if (ww.node_id) focusNodeInTopology(ww.node_id);
            },
          });
          chipG.appendChild(svgEl('title', {
            text: `${formatWaitingBreadcrumb(ww)}${ww.tmux_target ? ' (' + ww.tmux_target + ')' : ''}${ww.waiting_for ? ' — ' + ww.waiting_for : ''}\nClick to locate & copy switch-client`,
          }));
          chipG.appendChild(svgEl('rect', {
            x: cx, y: cy, width: chipW, height: 20, rx: 10,
            class: 'topo-svg-ww-bg',
          }));
          chipG.appendChild(svgEl('text', {
            x: cx + chipW / 2, y: cy + 13.5,
            'text-anchor': 'middle',
            class: 'topo-svg-ww-txt',
            text: wLabel,
          }));
          g.appendChild(chipG);
          cx += chipW + 5;
        }
        const rem = Math.max(0, (n.waiting_children || n.waiting_windows.length) - top.length);
        if (rem > 0) {
          g.appendChild(svgEl('text', {
            x: cx + 2, y: cy + 13.5,
            class: 'topo-svg-ww-more',
            text: `+${rem}`,
          }));
        }
      }

      // Live +/- expand/collapse pill on right edge if node has children.
      if (hasChildren) {
        const btnG = svgEl('g', {
          class: 'topo-node-btn',
          transform: `translate(${p.w - 11}, ${p.h / 2})`,
          onClick: (ev) => {
            ev.stopPropagation();
            if (state.collapsed.has(id)) state.collapsed.delete(id);
            else state.collapsed.add(id);
            renderTopologyWorkspace();
          },
        });
        btnG.appendChild(svgEl('circle', { r: 10, class: 'topo-toggle-circle' }));
        btnG.appendChild(svgEl('text', {
          x: 0, y: 4,
          'text-anchor': 'middle',
          class: 'topo-toggle-sign',
          text: collapsed ? '+' : '−',
        }));
        g.appendChild(btnG);
      }

      nodesLayer.appendChild(g);
    }

    applyCameraTransform();
  }

  function applyCameraTransform() {
    const vp = document.getElementById('topo-viewport');
    if (vp) {
      vp.setAttribute('transform', `translate(${state.cam.tx.toFixed(1)}, ${state.cam.ty.toFixed(1)}) scale(${state.cam.scale.toFixed(3)})`);
    }
    const zLbl = document.getElementById('topo-zoom-readout');
    if (zLbl) zLbl.textContent = Math.round(state.cam.scale * 100) + '%';
  }

  function fitGraphView() {
    const svg = document.getElementById('topo-svg');
    if (!svg || state.nodePos.size === 0) return;
    const rect = svg.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;

    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const p of state.nodePos.values()) {
      if (p.x < minX) minX = p.x;
      if (p.y < minY) minY = p.y;
      if (p.x + p.w > maxX) maxX = p.x + p.w;
      if (p.y + p.h > maxY) maxY = p.y + p.h;
    }
    const pad = 42;
    const bw = Math.max(1, maxX - minX);
    const bh = Math.max(1, maxY - minY);
    const scale = Math.min(1.15, Math.max(0.18, Math.min((rect.width - pad * 2) / bw, (rect.height - pad * 2) / bh)));
    const tx = (rect.width - bw * scale) / 2 - minX * scale;
    const ty = Math.max(pad - minY * scale, (rect.height - bh * scale) / 2 - minY * scale);
    state.cam = { tx, ty, scale };
    applyCameraTransform();
  }

  function centerOnNode(nodeId) {
    const svg = document.getElementById('topo-svg');
    const p = state.nodePos.get(nodeId);
    if (!svg || !p) return;
    const rect = svg.getBoundingClientRect();
    const scale = Math.max(0.75, Math.min(1.15, state.cam.scale));
    state.cam = {
      scale,
      tx: rect.width / 2 - (p.x + p.w / 2) * scale,
      ty: rect.height / 2 - (p.y + p.h / 2) * scale,
    };
    applyCameraTransform();
  }

  function zoomBy(factor, clientX, clientY) {
    const svg = document.getElementById('topo-svg');
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const mx = (clientX !== undefined ? clientX - rect.left : rect.width / 2);
    const my = (clientY !== undefined ? clientY - rect.top : rect.height / 2);
    const next = Math.min(2.4, Math.max(0.15, state.cam.scale * factor));
    const ratio = next / state.cam.scale;
    state.cam.tx = mx - (mx - state.cam.tx) * ratio;
    state.cam.ty = my - (my - state.cam.ty) * ratio;
    state.cam.scale = next;
    applyCameraTransform();
  }

  function showEdgeTooltip(ev, ce, fromNode, toNode) {
    const tip = document.getElementById('topo-edge-tooltip');
    if (!tip) return;
    clearEl(tip);
    tip.appendChild(el('div', { className: 'topo-tip-head' }, [
      el('span', { className: 'badge ' + (ce.confidence === 'exact' ? 'green' : 'topo-role-badge'), text: ce.confidence }),
      el('strong', { text: ce.kind }),
      ce.count > 1 ? el('span', { className: 'badge', text: `×${ce.count}` }) : null,
    ]));
    tip.appendChild(el('div', {
      className: 'topo-tip-route',
      text: `${fromNode.label || fromNode.id} → ${toNode.label || toNode.id}`,
    }));
    if (ce.reasons && ce.reasons.length > 0) {
      tip.appendChild(el('div', { className: 'topo-tip-reason', text: ce.reasons.join(' • ') }));
    }
    tip.style.display = 'block';
    moveEdgeTooltip(ev);
  }

  function moveEdgeTooltip(ev) {
    const tip = document.getElementById('topo-edge-tooltip');
    const wrap = document.getElementById('topo-graph-wrap');
    if (!tip || !wrap) return;
    const r = wrap.getBoundingClientRect();
    const x = Math.min(r.width - 280, Math.max(10, ev.clientX - r.left + 14));
    const y = Math.min(r.height - 90, Math.max(10, ev.clientY - r.top + 14));
    tip.style.left = x + 'px';
    tip.style.top = y + 'px';
  }

  function hideEdgeTooltip() {
    const tip = document.getElementById('topo-edge-tooltip');
    if (tip) tip.style.display = 'none';
  }

  // --- Dense Searchable Collapsible Tree Table View ---
  function renderTreeTable(snap) {
    const tbody = document.getElementById('topo-tree-tbody');
    if (!tbody) return;
    clearEl(tbody);

    const idx = buildTreeIndex(snap);
    const { keep, forceExpand } = computeKeepSet(snap, idx);
    const visibleRoots = keep ? idx.roots.filter(r => keep.has(r.id)) : idx.roots;

    if (visibleRoots.length === 0) {
      tbody.appendChild(el('tr', {}, [
        el('td', { colspan: '6', className: 'topo-tree-empty', text: 'No nodes match current filter.' }),
      ]));
      return;
    }

    const renderRow = (n, depth) => {
      const allKids = idx.children.get(n.id) || [];
      const kids = keep ? allKids.filter(k => keep.has(k.id)) : allKids;
      const hasKids = kids.length > 0;
      const collapsed = !forceExpand.has(n.id) && state.treeCollapsed.has(n.id);
      const isSel = state.selectedNodeId === n.id;

      // Cell 1: Indented name + twisty + inline waiting_windows chips on session/namespace rows!
      const nameWrap = el('div', { className: 'tree-name-cell', style: { paddingLeft: (depth * 18) + 'px' } });
      if (hasKids) {
        nameWrap.appendChild(el('button', {
          type: 'button',
          className: 'tree-twisty-btn',
          text: collapsed ? '▸' : '▾',
          onClick: (ev) => {
            ev.stopPropagation();
            if (state.treeCollapsed.has(n.id)) state.treeCollapsed.delete(n.id);
            else state.treeCollapsed.add(n.id);
            renderTreeTable(snap);
          },
        }));
      } else {
        nameWrap.appendChild(el('span', { className: 'tree-twisty-spacer' }));
      }
      nameWrap.appendChild(el('span', { className: 'tree-kind-icon', text: kindIcon(n.kind) }));
      const labelText = n.kind === 'tmux_window'
        ? `${formatWindowLabel(n.tmux_window_index || 0, n.tmux_window || n.label)}`
        : (n.label || n.id);
      nameWrap.appendChild(el('span', { className: 'tree-label', text: labelText, title: n.tmux_session || n.label || n.id }));
      if (hasKids) {
        const descPanes = idx.paneCount.get(n.id) || 0;
        nameWrap.appendChild(el('span', { className: 'badge', text: String(descPanes || kids.length) }));
      }

      // Inline clickable waiting-window chips on tmux_session / namespace rows (especially when collapsed!).
      if ((n.kind === 'tmux_session' || n.kind === 'namespace') && Array.isArray(n.waiting_windows) && n.waiting_windows.length > 0) {
        const top = n.waiting_windows.slice(0, 3);
        for (const ww of top) {
          const chipTxt = `⚠ ${formatWindowLabel(ww.window_index || 0, ww.window_name || ww.label)}`;
          nameWrap.appendChild(el('button', {
            type: 'button',
            className: 'ww-chip',
            title: `${formatWaitingBreadcrumb(ww)}${ww.tmux_target ? ' (' + ww.tmux_target + ')' : ''}${ww.waiting_for ? ' — ' + ww.waiting_for : ''}\nClick to select & copy switch-client`,
            text: truncate(chipTxt, 22),
            onClick: (ev) => {
              ev.stopPropagation();
              if (ww.tmux_target) copyCommand(tmuxSwitchCmd(ww.tmux_target));
              if (ww.node_id) {
                state.selectedNodeId = ww.node_id;
                expandAncestorsForNode(ww.node_id);
                renderTopologyWorkspace();
              }
            },
          }));
        }
        const rem = Math.max(0, (n.waiting_children || n.waiting_windows.length) - top.length);
        if (rem > 0) {
          nameWrap.appendChild(el('span', { className: 'ww-chip-more', text: `+${rem} more` }));
        }
      }

      // Cell 2: Status
      const statusTxt = n.status === 'waiting' && n.waiting_for
        ? `waiting: ${n.waiting_for}`
        : (n.waiting_children > 0 && (n.kind === 'namespace' || n.kind === 'tmux_session' || n.kind === 'tmux_window'))
          ? `waiting (${n.waiting_children})`
          : n.status;
      const statusCell = el('td', {}, [
        el('span', { className: statusBadgeClass(n.status), text: truncate(statusTxt, 28), title: statusTxt }),
      ]);

      // Cell 3: Harness & Role
      const hrCell = el('td', {}, [
        n.harness ? el('span', { className: 'badge', text: n.harness }) : (n.command ? el('span', { className: 'tree-muted', text: n.command }) : null),
        n.role ? el('span', { className: 'badge topo-role-badge', style: { marginLeft: '4px' }, text: n.role }) : null,
      ]);

      // Cell 4: Repo / Branch
      const repoName = n.repo_root ? n.repo_root.split('/').filter(Boolean).pop() : '';
      const repoCell = el('td', { className: 'tree-repo-cell', title: n.cwd || n.repo_root || '' }, [
        repoName ? el('span', { text: repoName }) : null,
        n.worktree_branch ? el('span', { className: 'badge green', style: { marginLeft: '4px' }, text: (n.is_worktree ? '🌿 ' : '') + truncate(n.worktree_branch, 22) }) : null,
      ]);

      // Cell 5: Target
      const targetCell = el('td', {}, [
        n.tmux_target ? el('code', { className: 'jump-pane-id', text: n.tmux_target }) : null,
      ]);

      // Cell 6: Actions
      const acts = [];
      if (n.tmux_target) {
        acts.push(el('button', {
          type: 'button',
          className: 'jump-mini-btn',
          title: `Copy: ${tmuxSwitchCmd(n.tmux_target)}`,
          text: '⧉ Copy',
          onClick: (ev) => {
            ev.stopPropagation();
            copyCommand(tmuxSwitchCmd(n.tmux_target), ev.currentTarget);
          },
        }));
      }
      if (n.kind === 'yoke_session' && n.session_id) {
        acts.push(el('a', {
          href: '/?session=' + encodeURIComponent(n.session_id),
          className: 'jump-mini-btn',
          text: 'Open',
          onClick: (ev) => ev.stopPropagation(),
        }));
      }
      const actCell = el('td', {}, [el('div', { className: 'jump-actions' }, acts)]);

      const tr = el('tr', {
        className: 'topo-tree-row' + (isSel ? ' selected' : '') + (n.status === 'waiting' ? ' is-waiting' : ''),
        dataset: { nodeId: n.id },
        onClick: () => {
          state.selectedNodeId = n.id;
          renderTopologyWorkspace();
        },
      }, [
        el('td', {}, [nameWrap]),
        statusCell,
        hrCell,
        repoCell,
        targetCell,
        actCell,
      ]);
      tbody.appendChild(tr);

      if (hasKids && !collapsed) {
        const bypassCap = Boolean(state.topoSearch.trim()) || state.topoWaitingOnly;
        if (n.kind === 'tmux_session' && !bypassCap) {
          const waitKids = kids.filter(k => k.status === 'waiting' || k.waiting_children > 0).length;
          const cap = Math.max(8, waitKids);
          const expanded = state.treeExpandedCaps.has(n.id);
          const shown = expanded ? kids : kids.slice(0, cap);
          const hidden = kids.length - shown.length;
          for (const ch of shown) renderRow(ch, depth + 1);
          if (hidden > 0) {
            tbody.appendChild(el('tr', { className: 'topo-tree-cap-row' }, [
              el('td', { colspan: '6' }, [
                el('button', {
                  type: 'button',
                  className: 'jump-cap-btn',
                  style: { marginLeft: ((depth + 1) * 18) + 'px', width: 'auto' },
                  text: `Show ${hidden} more ${hidden === 1 ? 'window' : 'windows'}`,
                  onClick: (ev) => {
                    ev.stopPropagation();
                    state.treeExpandedCaps.add(n.id);
                    renderTreeTable(snap);
                  },
                }),
              ]),
            ]));
          } else if (kids.length > cap && expanded) {
            tbody.appendChild(el('tr', { className: 'topo-tree-cap-row' }, [
              el('td', { colspan: '6' }, [
                el('button', {
                  type: 'button',
                  className: 'jump-cap-btn',
                  style: { marginLeft: ((depth + 1) * 18) + 'px', width: 'auto' },
                  text: 'Show fewer windows',
                  onClick: (ev) => {
                    ev.stopPropagation();
                    state.treeExpandedCaps.delete(n.id);
                    renderTreeTable(snap);
                  },
                }),
              ]),
            ]));
          }
        } else {
          for (const ch of kids) renderRow(ch, depth + 1);
        }
      }
    };

    for (const r of visibleRoots) renderRow(r, 0);
  }

  // --- Right-hand Inspector Panel ---
  function renderInspector(snap) {
    const panel = document.getElementById('topo-inspector');
    if (!panel) return;
    clearEl(panel);

    const byId = new Map((snap.nodes || []).map(n => [n.id, n]));
    const n = state.selectedNodeId ? byId.get(state.selectedNodeId) : null;

    if (!n) {
      panel.appendChild(el('div', { className: 'insp-empty' }, [
        el('div', { className: 'insp-empty-icon', text: '◈' }),
        el('div', { className: 'insp-empty-title', text: 'Inspect a node' }),
        el('div', { className: 'insp-empty-sub', text: 'Click any namespace, session, window, pane, or agent to view metadata, dependencies, and jump commands.' }),
      ]));
      return;
    }

    // Header
    panel.appendChild(el('div', { className: 'insp-sec' }, [
      el('div', { className: 'insp-head' }, [
        el('div', { className: 'insp-head-badges' }, [
          el('span', { className: 'badge', text: n.kind }),
          el('span', { className: statusBadgeClass(n.status), text: n.status }),
          n.role ? el('span', { className: 'badge topo-role-badge', text: n.role }) : null,
        ]),
        el('button', {
          type: 'button',
          className: 'icon-btn',
          style: { padding: '2px 6px' },
          text: '×',
          title: 'Close inspector selection',
          onClick: () => {
            state.selectedNodeId = null;
            renderTopologyWorkspace();
          },
        }),
      ]),
      el('div', { className: 'insp-title', text: n.label || n.id }),
      n.waiting_for ? el('div', { className: 'insp-wait-banner', text: `⚠ Waiting: ${n.waiting_for}` }) : null,
      buildInspectorActions(n),
    ]));

    // If container has waiting_windows, surface clickable jump chips right at the top of Inspector!
    if (Array.isArray(n.waiting_windows) && n.waiting_windows.length > 0) {
      const wwSec = el('div', { className: 'insp-sec' }, [
        el('div', { className: 'drawer-h' }, [
          el('span', { text: `Waiting Windows (${n.waiting_children || n.waiting_windows.length})` }),
        ]),
      ]);
      for (const ww of n.waiting_windows) {
        const row = el('div', {
          className: 'insp-edge-item',
          onClick: () => {
            if (ww.tmux_target) copyCommand(tmuxSwitchCmd(ww.tmux_target));
            if (ww.node_id) focusNodeInTopology(ww.node_id);
          },
        }, [
          el('div', { className: 'insp-edge-top' }, [
            el('span', { className: 'badge amber', text: formatWindowLabel(ww.window_index || 0, ww.window_name || ww.label) }),
            ww.tmux_target ? el('code', { className: 'jump-pane-id', text: ww.tmux_target }) : null,
          ]),
          el('div', { className: 'insp-edge-reason', text: `${ww.tmux_session || ''}${ww.waiting_for ? ' · ' + ww.waiting_for : ''}` }),
        ]);
        wwSec.appendChild(row);
      }
      panel.appendChild(wwSec);
    }

    // Metadata KV table
    const kvRows = [
      ['Kind', n.kind],
      ['Status', n.status],
      ['Waiting For', n.waiting_for],
      ['Harness', n.harness],
      ['Origin', n.origin],
      ['Role', n.role],
      ['Tmux Target', n.tmux_target],
      ['Session : Win', n.tmux_session ? `${n.tmux_session}${n.tmux_window ? ' : ' + formatWindowLabel(n.tmux_window_index || 0, n.tmux_window) : ''}` : ''],
      ['PID', n.pid ? String(n.pid) : ''],
      ['Command', n.command],
      ['Cwd', n.cwd],
      ['Repo Root', n.repo_root],
      ['Branch', n.worktree_branch ? `${n.worktree_branch}${n.is_worktree ? ' (worktree)' : ' (main)'}` : ''],
      ['Agent ID', n.agent_id],
      ['Session ID', n.session_id],
      ['Updated', n.updated_at],
    ].filter(([, v]) => Boolean(v));

    const metaSec = el('div', { className: 'insp-sec' }, [
      el('div', { className: 'drawer-h' }, [el('span', { text: 'Metadata' })]),
    ]);
    const kvGrid = el('div', { className: 'insp-kv' });
    for (const [k, v] of kvRows) {
      kvGrid.appendChild(el('div', { className: 'insp-k', text: k }));
      kvGrid.appendChild(el('div', { className: 'insp-v', text: String(v), title: String(v) }));
    }
    metaSec.appendChild(kvGrid);
    panel.appendChild(metaSec);

    // Incoming & Outgoing edges
    const incoming = (snap.edges || []).filter(e => e.to === n.id);
    const outgoing = (snap.edges || []).filter(e => e.from === n.id);

    const renderEdgeSection = (title, list, dir) => {
      const sec = el('div', { className: 'insp-sec' }, [
        el('div', { className: 'drawer-h' }, [el('span', { text: `${title} (${list.length})` })]),
      ]);
      if (list.length === 0) {
        sec.appendChild(el('div', { className: 'tree-muted', text: 'None' }));
        return sec;
      }
      for (const e of list) {
        const otherId = dir === 'in' ? e.from : e.to;
        const other = byId.get(otherId);
        const item = el('div', {
          className: 'insp-edge-item',
          onClick: () => {
            if (other) focusNodeInTopology(other.id);
          },
        }, [
          el('div', { className: 'insp-edge-top' }, [
            el('span', { className: 'badge ' + (e.confidence === 'exact' ? 'green' : 'topo-role-badge'), text: e.confidence }),
            el('span', { className: 'badge', text: e.kind }),
          ]),
          el('div', {
            className: 'insp-edge-node',
            text: (dir === 'in' ? '← ' : '→ ') + (other ? (other.label || other.id) : otherId),
          }),
          e.reason ? el('div', { className: 'insp-edge-reason', text: e.reason }) : null,
        ]);
        sec.appendChild(item);
      }
      return sec;
    };

    panel.appendChild(renderEdgeSection('Incoming Edges', incoming, 'in'));
    panel.appendChild(renderEdgeSection('Outgoing Edges', outgoing, 'out'));
  }

  function buildInspectorActions(n) {
    const row = el('div', { className: 'btn-row', style: { marginTop: '10px' } });
    if (n.tmux_target) {
      row.appendChild(el('button', {
        type: 'button',
        className: 'sm-btn primary',
        text: `⧉ Copy switch-client -t ${n.tmux_target}`,
        onClick: (ev) => copyCommand(tmuxSwitchCmd(n.tmux_target), ev.currentTarget),
      }));
    }
    if (n.kind === 'yoke_session' && n.session_id) {
      row.appendChild(el('a', {
        href: '/?session=' + encodeURIComponent(n.session_id),
        className: 'sm-btn',
        style: { textDecoration: 'none' },
        text: '↗ Open in Chat',
      }));
    }
    if (state.topoView === 'tree') {
      row.appendChild(el('button', {
        type: 'button',
        className: 'sm-btn',
        text: '◎ Focus in Graph',
        onClick: () => {
          state.topoView = 'graph';
          expandAncestorsForNode(n.id);
          renderTopologyWorkspace();
          requestAnimationFrame(() => centerOnNode(n.id));
        },
      }));
    } else if (state.nodePos.has(n.id)) {
      row.appendChild(el('button', {
        type: 'button',
        className: 'sm-btn',
        text: '◎ Center',
        onClick: () => centerOnNode(n.id),
      }));
    }
    return row;
  }

  // --- Wire Event Handlers ---
  function initTopologyUI() {
    // Sidebar tabs
    document.getElementById('sidebar-tab-sessions')?.addEventListener('click', () => setSidebarTab('sessions'));
    document.getElementById('sidebar-tab-jump')?.addEventListener('click', () => setSidebarTab('jump'));

    // Main stage switcher
    document.getElementById('view-tab-chat')?.addEventListener('click', () => setStageView('chat'));
    document.getElementById('view-tab-topology')?.addEventListener('click', () => setStageView('topology'));

    // Jump controls
    document.getElementById('jump-search')?.addEventListener('input', (ev) => {
      state.jumpSearch = ev.target.value || '';
      renderJumpView();
    });
    document.querySelectorAll('.jump-filter-pill').forEach(btn => {
      btn.addEventListener('click', () => {
        state.jumpFilter = btn.dataset.filter || 'all';
        document.querySelectorAll('.jump-filter-pill').forEach(b => b.classList.toggle('active', b === btn));
        renderJumpView();
      });
    });
    document.getElementById('jump-include-shells')?.addEventListener('change', (ev) => {
      state.jumpIncludeShells = Boolean(ev.target.checked);
      loadJumpSnapshot(false);
    });
    document.getElementById('jump-refresh-btn')?.addEventListener('click', () => loadJumpSnapshot(true));

    // Topology toolbar controls
    document.getElementById('topo-view-graph')?.addEventListener('click', () => {
      state.topoView = 'graph';
      renderTopologyWorkspace();
      requestAnimationFrame(() => fitGraphView());
    });
    document.getElementById('topo-view-tree')?.addEventListener('click', () => {
      state.topoView = 'tree';
      renderTopologyWorkspace();
    });
    document.getElementById('topo-search')?.addEventListener('input', (ev) => {
      state.topoSearch = ev.target.value || '';
      renderTopologyWorkspace();
    });
    document.getElementById('topo-opt-inferred')?.addEventListener('change', (ev) => {
      state.topoIncludeInferred = Boolean(ev.target.checked);
      loadTopoSnapshot(false, false);
    });
    document.getElementById('topo-opt-shells')?.addEventListener('change', (ev) => {
      state.topoIncludeShells = Boolean(ev.target.checked);
      loadTopoSnapshot(false, false);
    });
    document.getElementById('topo-opt-waiting')?.addEventListener('change', (ev) => {
      state.topoWaitingOnly = Boolean(ev.target.checked);
      renderTopologyWorkspace();
      if (state.topoView === 'graph') requestAnimationFrame(() => fitGraphView());
    });
    document.getElementById('topo-expand-all-btn')?.addEventListener('click', () => {
      state.collapsed.clear();
      state.treeCollapsed.clear();
      renderTopologyWorkspace();
      if (state.topoView === 'graph') requestAnimationFrame(() => fitGraphView());
    });
    document.getElementById('topo-collapse-smart-btn')?.addEventListener('click', () => {
      if (state.topoSnapshot) applySmartCollapse(state.topoSnapshot);
      renderTopologyWorkspace();
      if (state.topoView === 'graph') requestAnimationFrame(() => fitGraphView());
    });
    document.getElementById('topo-fit-btn')?.addEventListener('click', () => fitGraphView());
    document.getElementById('topo-refresh-btn')?.addEventListener('click', () => loadTopoSnapshot(true, false));
    document.getElementById('topo-auto-btn')?.addEventListener('click', (ev) => {
      state.topoAutoRefresh = !state.topoAutoRefresh;
      ev.currentTarget.classList.toggle('active-pane', state.topoAutoRefresh);
      ev.currentTarget.textContent = state.topoAutoRefresh ? '⏱ Auto 10s: ON' : '⏱ Auto 10s';
      syncAutoRefreshTimer();
    });

    // Zoom controls
    document.getElementById('topo-zoom-in')?.addEventListener('click', () => zoomBy(1.22));
    document.getElementById('topo-zoom-out')?.addEventListener('click', () => zoomBy(1 / 1.22));
    document.getElementById('topo-zoom-fit')?.addEventListener('click', () => fitGraphView());

    // SVG Pan & Zoom interactions
    const svg = document.getElementById('topo-svg');
    if (svg) {
      svg.addEventListener('wheel', (ev) => {
        ev.preventDefault();
        const factor = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
        zoomBy(factor, ev.clientX, ev.clientY);
      }, { passive: false });

      svg.addEventListener('pointerdown', (ev) => {
        if (ev.button !== 0) return;
        if (ev.target.closest('.topo-node-btn, .topo-ww-chip')) return;
        state.isPanning = true;
        state.panStart = { x: ev.clientX, y: ev.clientY, tx: state.cam.tx, ty: state.cam.ty };
        svg.classList.add('panning');
        try { svg.setPointerCapture(ev.pointerId); } catch (_) {}
      });

      svg.addEventListener('pointermove', (ev) => {
        if (!state.isPanning) return;
        state.cam.tx = state.panStart.tx + (ev.clientX - state.panStart.x);
        state.cam.ty = state.panStart.ty + (ev.clientY - state.panStart.y);
        applyCameraTransform();
      });

      const endPan = () => {
        state.isPanning = false;
        svg.classList.remove('panning');
      };
      svg.addEventListener('pointerup', endPan);
      svg.addEventListener('pointercancel', endPan);
    }

    // Check optional ?view=topology query param on initial load.
    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get('view') === 'topology') {
      setStageView('topology');
    } else {
      // Lightweight initial fetch so the Jump tab waiting badge lights up immediately.
      fetchTopologyAPI({ inferred: false, shells: false, refresh: false })
        .then(snap => {
          state.jumpSnapshot = snap;
          updateWaitingBadges(snap);
        })
        .catch(() => {});
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initTopologyUI);
  } else {
    initTopologyUI();
  }
})();

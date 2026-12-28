#include "engine/js_engine.hpp"

namespace aib {
namespace {

// Group 0: Core DOM + Events + Forms + Timers + Storage + Location + History + Lazy Stubs
// Native C intrinsics from quickjs-ng provide atob, btoa, DOMException, and performance.now().
static const char* kBootstrapCoreJs = R"JS(
(function(g) {
  const _nodeCache = new Map();
  const _listeners = new Map();
  const _timers = [];
  const _macrotasks = [];
  const _pendingFetches = new Map();
  let _nextTimerId = 1;
  const _rt = {
    Event: null, EventTarget: null, _wrap: null, _macrotasks, _pendingFetches, _nodeCache,
    nextFetchId: 1,
    upgradeElement: null, upgradeSubtree: null, deliverMutations: null,
    resolveFetch: null, constructingCustomElId: 0, customElements: null
  };
  Object.defineProperty(g, '__aib_rt', { value: _rt, configurable: true });
  Object.defineProperty(g, '__aib_install_props', {
    value(obj) {
      for (const [k, v] of Object.entries(obj)) {
        Object.defineProperty(g, k, { value: v, writable: true, enumerable: true, configurable: true });
      }
    },
    configurable: true
  });
  function _defLazy(names, grp) {
    for (const n of names) {
      Object.defineProperty(g, n, {
        configurable: true, enumerable: true,
        get() {
          __aib_load_ext(grp);
          const d = Object.getOwnPropertyDescriptor(g, n);
          return (d && 'value' in d) ? d.value : undefined;
        },
        set(v) {
          Object.defineProperty(g, n, { value: v, writable: true, enumerable: true, configurable: true });
        }
      });
    }
  }
  function _getListenerMap(id) {
    let m = _listeners.get(id);
    if (!m) { m = new Map(); _listeners.set(id, m); }
    return m;
  }

  class Event {
    constructor(type, init = {}) {
      this.type = String(type);
      this.bubbles = !!init.bubbles;
      this.cancelable = !!init.cancelable;
      this.composed = !!init.composed;
      this.isTrusted = false;
      this.defaultPrevented = false;
      this.cancelBubble = false;
      this.eventPhase = 0;
      this.target = null;
      this.currentTarget = null;
      this.timeStamp = __aib_now_ms();
    }
    preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
    stopPropagation() { this.cancelBubble = true; }
    stopImmediatePropagation() { this.cancelBubble = true; this._stopImm = true; }
    initEvent(t, b, c, d) { this.type = String(t); this.bubbles = !!b; this.cancelable = !!c; if (d !== undefined) this.detail = d; }
    initCustomEvent(t, b, c, d) { this.initEvent(t, b, c, d); }
    initMouseEvent(t, b, c) { this.initEvent(t, b, c); }
    composedPath() { return this._path ? [...this._path.map((id) => id ? _wrap(id) : g.document), g] : []; }
    get srcElement() { return this.target; }
    get returnValue() { return !this.defaultPrevented; }
    set returnValue(v) { if (v === false) this.preventDefault(); }
  }
  function _evSub(Base, fn) {
    return class extends Base { constructor(t, i = {}) { super(t, i); fn(this, i); } };
  }
  const CustomEvent = _evSub(Event, (e, i) => { e.detail = i.detail; });
  const MouseEvent = _evSub(Event, (e, i) => { e.button = i.button || 0; e.clientX = i.clientX || 0; e.clientY = i.clientY || 0; });
  const KeyboardEvent = _evSub(Event, (e, i) => {
    e.key = i.key || ''; e.code = i.code || '';
    e.ctrlKey = !!i.ctrlKey; e.shiftKey = !!i.shiftKey; e.altKey = !!i.altKey; e.metaKey = !!i.metaKey;
  });
  const InputEvent = _evSub(Event, (e, i) => { e.data = i.data ?? null; e.inputType = i.inputType || 'insertText'; });
  const SubmitEvent = _evSub(Event, (e, i) => { e.submitter = i.submitter || null; });
  const FocusEvent = _evSub(Event, (e, i) => { e.relatedTarget = i.relatedTarget || null; });
  const PointerEvent = _evSub(MouseEvent, (e, i) => {
    e.pointerId = i.pointerId || 1; e.pointerType = i.pointerType || 'mouse';
    e.pressure = i.pressure || 0; e.width = i.width || 1; e.height = i.height || 1;
    e.isPrimary = i.isPrimary !== false;
  });
  const WheelEvent = _evSub(MouseEvent, (e, i) => {
    e.deltaX = +i.deltaX || 0; e.deltaY = +i.deltaY || 0; e.deltaZ = +i.deltaZ || 0; e.deltaMode = i.deltaMode | 0;
  });
  const CompositionEvent = _evSub(Event, (e, i) => { e.data = i.data || ''; });

  // A listener is a function or an object with handleEvent, and is added only once.
  const _isL = (fn) => typeof fn === 'function' || (!!fn && typeof fn === 'object');
  const _callL = (fn, self, ev) => typeof fn === 'function' ? fn.call(self, ev) : (typeof fn.handleEvent === 'function' ? fn.handleEvent(ev) : undefined);
  function _addL(owner, arr, type, fn, opts) {
    const capture = typeof opts === 'boolean' ? opts : !!(opts && opts.capture);
    const signal = opts && opts.signal;
    if ((signal && signal.aborted) || arr.some((x) => x.fn === fn && x.capture === capture)) return;
    arr.push({ fn, capture, once: !!(opts && opts.once) });
    if (signal) signal.addEventListener('abort', () => owner.removeEventListener(type, fn));
  }
  // Handlers set as properties: el.onclick = fn, window.onload = fn.
  function _callProp(obj, ev) {
    const h = obj['on' + ev.type];
    if (typeof h !== 'function') return false;
    try { if (h.call(obj, ev) === false && ev.cancelable) ev.preventDefault(); } catch (e) { console.error(String(e)); }
    return true;
  }

  class EventTarget {
    constructor() { this.__et = new Map(); }
    addEventListener(type, fn, opts) {
      if (!_isL(fn)) return;
      let arr = this.__et.get(type);
      if (!arr) { arr = []; this.__et.set(type, arr); }
      _addL(this, arr, type, fn, opts);
    }
    removeEventListener(type, fn) {
      const arr = this.__et.get(type); if (!arr) return;
      this.__et.set(type, arr.filter(x => x.fn !== fn));
    }
    dispatchEvent(ev) {
      ev.target = this; ev.currentTarget = this;
      const arr = this.__et.get(ev.type);
      if (arr) for (const e of [...arr]) {
        if (e.once) this.removeEventListener(ev.type, e.fn);
        _callL(e.fn, this, ev);
        if (ev._stopImm) break;
      }
      return !ev.defaultPrevented;
    }
  }
  _rt.Event = Event;
  _rt.EventTarget = EventTarget;

  function _parseStyle(str) {
    const map = {};
    if (!str) return map;
    for (const part of String(str).split(';')) {
      const idx = part.indexOf(':');
      if (idx > 0) {
        const k = part.slice(0, idx).trim().toLowerCase();
        const v = part.slice(idx + 1).trim();
        if (k) map[k] = v;
      }
    }
    return map;
  }
  const _camelToKebab = (s) => s.replace(/[A-Z]/g, m => '-' + m.toLowerCase());
  function _makeStyleProxy(id) {
    return new Proxy({}, {
      has(_, prop) { return typeof prop === 'string' && !/^(webkit|moz|ms|o)[A-Z]/i.test(prop); },
      get(_, prop) {
        if (prop === 'length') return Object.keys(_parseStyle(__aib_get_attr(id, 'style'))).length;
        if (prop === 'item') return (i) => Object.keys(_parseStyle(__aib_get_attr(id, 'style')))[i] || '';
        if (typeof prop === 'string' && /^\d+$/.test(prop)) return Object.keys(_parseStyle(__aib_get_attr(id, 'style')))[prop];
        if (prop === 'getPropertyPriority') return () => '';
        if (prop === 'cssText') return __aib_get_attr(id, 'style') || '';
        if (prop === 'setProperty') return (k, v, prio) => {
          const m = _parseStyle(__aib_get_attr(id, 'style'));
          k = String(k).toLowerCase();
          if (v === '' || v == null) delete m[k]; else m[k] = String(v) + (prio === 'important' ? ' !important' : '');
          __aib_set_attr(id, 'style', Object.entries(m).map(([a,b]) => a+':'+b).join('; '));
        };
        if (prop === 'removeProperty') return (k) => {
          const m = _parseStyle(__aib_get_attr(id, 'style'));
          delete m[k.toLowerCase()];
          __aib_set_attr(id, 'style', Object.entries(m).map(([a,b]) => a+':'+b).join('; '));
        };
        if (prop === 'getPropertyValue') return (k) => _parseStyle(__aib_get_attr(id, 'style'))[k.toLowerCase()] || '';
        return _parseStyle(__aib_get_attr(id, 'style'))[_camelToKebab(String(prop))] || '';
      },
      set(_, prop, val) {
        if (prop === 'cssText') { __aib_set_attr(id, 'style', String(val)); return true; }
        const m = _parseStyle(__aib_get_attr(id, 'style'));
        const k = _camelToKebab(String(prop));
        if (val === '' || val == null) delete m[k]; else m[k] = String(val);
        __aib_set_attr(id, 'style', Object.entries(m).map(([a,b]) => a+':'+b).join('; '));
        return true;
      }
    });
  }
  // Looks up names no object in the chain has, such as form.email or classList[0].
  const _fallback = (proto, find) => new Proxy(Object.create(proto), {
    get(t, p, self) { return typeof p !== 'string' || p in t ? Reflect.get(t, p, self) : find(self, p) ?? undefined; }
  });
  const _named = (C, find) => Object.setPrototypeOf(C.prototype, _fallback(Object.getPrototypeOf(C.prototype), find));
  const _isIndex = (p) => /^\d+$/.test(p);
  const _indexed = _fallback(Object.prototype, (list, p) => _isIndex(p) ? list.item(p) : undefined);
  function _makeClassList(id, attr = 'class') {
    const read = () => (__aib_get_attr(id, attr) || '').split(/\s+/).filter(Boolean);
    const write = (arr) => { const v = [...new Set(arr)].join(' '); if (v !== (__aib_get_attr(id, attr) || '')) __aib_set_attr(id, attr, v); };
    return {
      __proto__: _indexed,
      add(...cs) { const a = read(); for (const c of cs) if (c) a.push(String(c)); write(a); },
      remove(...cs) { const s = new Set(cs.map(String)); write(read().filter(x => !s.has(x))); },
      contains(c) { return read().includes(String(c)); },
      toggle(c, force) {
        const a = read(), has = a.includes(String(c));
        const want = force === undefined ? !has : !!force;
        if (want && !has) a.push(String(c));
        if (!want && has) { write(a.filter(x => x !== String(c))); return false; }
        write(a); return want;
      },
      replace(o, n) { const a = read(); const i = a.indexOf(String(o)); if (i < 0) return false; a[i] = String(n); write(a); return true; },
      get length() { return read().length; },
      get value() { return __aib_get_attr(id, attr) || ''; }, set value(v) { __aib_set_attr(id, attr, String(v)); },
      item(i) { return read()[i] ?? null; },
      forEach(cb, self) { read().forEach((c, i) => cb.call(self, c, i, this)); },
      supports(t) { return ['stylesheet', 'preload', 'modulepreload', 'prefetch'].includes(String(t)); },
      [Symbol.iterator]() { return read()[Symbol.iterator](); },
      toString() { return read().join(' '); }
    };
  }

  class NodeList extends Array { item(i) { return this[i] ?? null; } }
  class HTMLCollection extends NodeList { namedItem(n) { return this.find((e) => e.id === n || e.getAttribute('name') === n) || null; } }
  _named(HTMLCollection, (list, p) => _isIndex(p) ? undefined : list.namedItem(p));
  const _nodes = (ids) => NodeList.from(ids, (id) => _wrap(id));
  const _els = (ids) => HTMLCollection.from(ids, (id) => _wrap(id));
  class Attr {
    constructor(name, value) { this.name = name; this.value = value; }
    get localName() { return this.name; } get nodeName() { return this.name; } get nodeValue() { return this.value; }
    get nodeType() { return 2; } get specified() { return true; } get namespaceURI() { return null; } get prefix() { return null; }
  }
  class NamedNodeMap extends Array {
    item(i) { return this[i] ?? null; }
    getNamedItem(n) { return this.find((a) => a.name === n) || null; }
    setNamedItem(a) { this._el.setAttribute(a.name, a.value); }
    removeNamedItem(n) { this._el.removeAttribute(n); }
  }
  _named(NamedNodeMap, (map, p) => _isIndex(p) ? undefined : map.getNamedItem(p));

  // Scripts and links a page adds itself. As in a browser, a script runs once: when it is first in
  // the document with a source or text. Markup set through innerHTML never gets here.
  const _added = new Set();
  const _addedFetches = new Map();
  const _inOrder = [];
  const _markScripts = (frag) => { for (const id of __aib_get_by_tag(frag.__id, 'script')) _added.add(id); return frag; };
  function _fetchAdded(el) {
    const rid = _rt.nextFetchId++;
    _addedFetches.set(rid, el);
    if (!__aib_fetch_script(rid, el.src, el.__id, el.type.trim().toLowerCase() === 'module')) _macrotasks.push(() => _rt.scriptDone(rid, false));
  }
  _rt.scriptDone = (rid, ok) => {
    const el = _addedFetches.get(rid);
    _addedFetches.delete(rid);
    if (!el) return;
    el.dispatchEvent(new Event(ok ? 'load' : 'error'));
    if (_inOrder[0] === el) { _inOrder.shift(); if (_inOrder.length) _fetchAdded(_inOrder[0]); }
  };
  function _runAdded() {
    for (const id of [..._added]) {
      const el = _wrap(id);
      if (!_added.has(id) || !el.isConnected) continue;
      if (el.tagName === 'LINK') {
        if (el.href) { _added.delete(id); _macrotasks.push(() => el.dispatchEvent(new Event('load'))); }
        continue;
      }
      const src = el.src, type = el.type.trim().toLowerCase();
      if (!src && !el.textContent) continue;
      _added.delete(id);
      if (type && type !== 'module' && !/^(text|application)\/(x-)?(java|ecma)script$/.test(type)) continue;
      if (type !== 'module' && el.hasAttribute('nomodule')) continue;
      if (!src) __aib_run_script(id, el.textContent, type === 'module');
      else if (el._async === false) { _inOrder.push(el); if (_inOrder.length === 1) _fetchAdded(el); }
      else _fetchAdded(el);
    }
  }
  function _inserted(parentId, child) {
    if (_rt.upgradeSubtree) _rt.upgradeSubtree(child instanceof DocumentFragment ? parentId : child.__id);
    if (_added.size) _runAdded();
  }

  class Node {
    constructor(id) { this.__id = id; }
    get nodeName() { return '#document-fragment'; }
    get nodeValue() { return null; } set nodeValue(v) {}
    get baseURI() { return __aib_resolve_url('', undefined)?.href ?? g.location.href; }
    hasChildNodes() { return !!this.firstChild; }
    isSameNode(o) { return o === this; }
    isEqualNode(o) { return o === this || (!!o && o.nodeType === this.nodeType && (this.nodeType === 1 ? o.outerHTML === this.outerHTML : o.textContent === this.textContent)); }
    normalize() {}
    compareDocumentPosition(o) {
      if (o === this) return 0;
      const up = (n) => { const a = []; for (; n; n = n.parentNode) a.unshift(n); return a; };
      const a = up(this), b = up(o);
      if (a[0] !== b[0]) return 35;
      let i = 0; while (a[i] && a[i] === b[i]) i++;
      if (!a[i]) return 20;
      if (!b[i]) return 10;
      for (let n = a[i]; n; n = n.nextSibling) if (n === b[i]) return 4;
      return 2;
    }
    get nodeType() { const i = __aib_node_info(this.__id); return i ? i.nodeType : 1; }
    get parentNode() {
      const i = __aib_node_info(this.__id);
      if (!i) return null;
      return i.parent ? _wrap(i.parent) : (i.tagName === 'HTML' && this.__id === __aib_doc_root_ids().html ? g.document : null);
    }
    get parentElement() { const p = this.parentNode; return (p && p.nodeType === 1) ? p : null; }
    get firstChild() { const i = __aib_node_info(this.__id); return i && i.firstChild ? _wrap(i.firstChild) : null; }
    get lastChild() { const i = __aib_node_info(this.__id); return i && i.lastChild ? _wrap(i.lastChild) : null; }
    get previousSibling() { const i = __aib_node_info(this.__id); return i && i.prevSibling ? _wrap(i.prevSibling) : null; }
    get nextSibling() { const i = __aib_node_info(this.__id); return i && i.nextSibling ? _wrap(i.nextSibling) : null; }
    get childNodes() { return _nodes(__aib_children(this.__id, false)); }
    get textContent() { return __aib_get_text(this.__id); }
    set textContent(v) { __aib_set_text(this.__id, v == null ? '' : String(v)); }
    get isConnected() {
      let cur = this.__id;
      for (let guard = 0; guard < 256; guard++) {
        if (cur === 0) return true;
        const i = __aib_node_info(cur);
        if (!i) return false;
        if (i.parent) cur = i.parent;
        else if (i.isShadow && i.shadowHost) cur = i.shadowHost;
        else return cur === __aib_doc_root_ids().html;
      }
      return false;
    }
    get ownerDocument() { return g.document; }
    getRootNode() { const rid = __aib_get_root_node(this.__id); return rid === 0 ? g.document : _wrap(rid); }
    contains(other) { return !!(other && other.__id !== undefined && __aib_contains(this.__id, other.__id)); }
    cloneNode(deep = false) { return _wrap(__aib_clone_node(this.__id, !!deep)); }
    appendChild(child) {
      if (!child || !child.__id) return child;
      __aib_append_child(this.__id, child.__id);
      _inserted(this.__id, child);
      return child;
    }
    append(...nodes) { for (const n of nodes) this.appendChild(typeof n === 'string' ? g.document.createTextNode(n) : n); }
    prepend(...nodes) {
      const first = this.firstChild;
      for (const n of nodes) this.insertBefore(typeof n === 'string' ? g.document.createTextNode(n) : n, first);
    }
    insertBefore(n, r) {
      if (!n || !n.__id) return n;
      __aib_insert_before(this.__id, n.__id, r && r.__id ? r.__id : 0);
      _inserted(this.__id, n);
      return n;
    }
    replaceChild(n, o) {
      if (!n || !n.__id || !o || !o.__id) return o;
      __aib_replace_child(this.__id, n.__id, o.__id);
      _inserted(this.__id, n);
      return o;
    }
    removeChild(child) {
      if (child && child.__id) {
        __aib_remove_child(this.__id, child.__id);
        if (child.__upgraded) child.__conn = false;
        if (child.__upgraded && typeof child.disconnectedCallback === 'function') {
          try { child.disconnectedCallback(); } catch (e) { console.error(String(e)); }
        }
      }
      return child;
    }
    remove() { const p = this.parentNode; if (p) p.removeChild(this); }
    get nextElementSibling() { let c = this.nextSibling; while (c && c.nodeType !== 1) c = c.nextSibling; return c; }
    get previousElementSibling() { let c = this.previousSibling; while (c && c.nodeType !== 1) c = c.previousSibling; return c; }
    before(...nodes) { const p = this.parentNode; if (!p) return; for (const n of nodes) p.insertBefore(typeof n === 'string' ? g.document.createTextNode(n) : n, this); }
    after(...nodes) { const p = this.parentNode; if (!p) return; const nx = this.nextSibling; for (const n of nodes) p.insertBefore(typeof n === 'string' ? g.document.createTextNode(n) : n, nx); }
    replaceWith(...nodes) { const p = this.parentNode; if (!p) return; this.before(...nodes); p.removeChild(this); }
    replaceChildren(...nodes) {
      __aib_clear_children(this.__id);
      for (const n of nodes) {
        if (n != null) this.appendChild(typeof n === 'string' ? g.document.createTextNode(n) : n);
      }
    }
    addEventListener(type, fn, opts) {
      if (!_isL(fn)) return;
      const m = _getListenerMap(this.__id);
      let arr = m.get(type);
      if (!arr) { arr = []; m.set(type, arr); }
      _addL(this, arr, type, fn, opts);
      __aib_mark_listener(this.__id);
    }
    removeEventListener(type, fn) {
      const m = _listeners.get(this.__id); if (!m) return;
      const arr = m.get(type); if (!arr) return;
      m.set(type, arr.filter(x => x.fn !== fn));
    }
    dispatchEvent(ev) {
      if (!ev) return true;
      return ev.type === 'click' && ev instanceof MouseEvent ? _clickEvent(this, ev) : _dispatch(this, ev);
    }
  }
  const _dispatch = (node, ev) => {
    const path = [];
    let curId = node.__id;
    for (let g0 = 0; g0 < 256; g0++) {
      path.push(curId);
      if (curId === 0) break;
      const info = __aib_node_info(curId);
      if (!info) break;
      if (info.parent) curId = info.parent;
      else if (info.isShadow && info.shadowHost && ev.composed) curId = info.shadowHost;
      else if (info.isShadow) break;
      else curId = 0;
    }
    ev.target = node;
    ev._path = path;
    const runAt = (id, phase) => {
      if (id === 0 && ev.type === 'load') return true;  // a resource's load event never reaches the window
      const obj = id === 0 ? g.document : _wrap(id);
      ev.currentTarget = obj;
      ev.eventPhase = phase;
      const m = _listeners.get(id);
      if (m) {
        const arr = m.get(ev.type);
        if (arr) {
          for (const entry of [...arr]) {
            if (phase === 1 && !entry.capture) continue;
            if (phase === 3 && entry.capture) continue;
            if (entry.once) obj.removeEventListener(ev.type, entry.fn);
            try { _callL(entry.fn, obj, ev); } catch (e) { console.error(String(e)); }
            if (ev._stopImm) return false;
          }
        }
      }
      if (phase >= 2 && id === 0) { _callProp(g.document, ev); _callProp(g, ev); }
      else if (phase >= 2 && !_callProp(obj, ev)) {
        const t = ev.type;
        if (t === 'load' || t === 'error' || t === 'click' || t === 'submit' || t === 'change' || t === 'input' || t === 'keydown' || t === 'keyup') {
          const inline = __aib_get_attr(id, 'on' + t);
          if (inline) {
            try {
              const res = (new Function('event', inline)).call(obj, ev);
              if (res === false && ev.cancelable) ev.preventDefault();
            } catch (e) { console.error(String(e)); }
          }
        }
      }
      return !ev.cancelBubble;
    };
    for (let i = path.length - 1; i >= 1; i--) if (!runAt(path[i], 1)) return !ev.defaultPrevented;
    if (!runAt(path[0], 2)) return !ev.defaultPrevented;
    if (ev.bubbles) for (let i = 1; i < path.length; i++) if (!runAt(path[i], 3)) break;
    return !ev.defaultPrevented;
  };
  // What a click does besides running handlers. The engine itself follows a link and submits a
  // form when it clicks that very element, so trusted clicks leave those to it.
  const _clickEvent = (node, ev) => {
    const el = _activated(node);
    if (!el || (el !== node && !ev.bubbles) || __aib_is_control_disabled(el.__id)) return _dispatch(node, ev);
    const tag = el.tagName, type = tag === 'INPUT' || tag === 'BUTTON' ? el.type.toLowerCase() : '';
    const box = tag === 'INPUT' && (type === 'checkbox' || type === 'radio');
    if (ev.isTrusted && el === node && (box || type === 'submit' || type === 'reset' || type === 'image' || tag === 'BUTTON')) return _dispatch(node, ev);
    const was = box && el.checked, group = type === 'radio' && !was ? _radioGroup(el).find((r) => r.checked) : null;
    if (box) el.checked = type === 'radio' || !was;
    const ok = _dispatch(node, ev);
    if (box) {
      if (!ok) { el.checked = was; if (group) group.checked = true; }
      else if (el.checked !== was && el.isConnected) for (const t of ['input', 'change']) el.dispatchEvent(new Event(t, { bubbles: true, composed: true }));
    }
    if (!ok || box) return ok;
    if (tag === 'A' || tag === 'AREA') {
      const href = el.getAttribute('href').trim();
      if (/^javascript:/i.test(href)) {
        let code = href.slice(11);
        try { code = decodeURIComponent(code); } catch (e) {}
        try { (0, eval)(code); } catch (e) { console.error(String(e)); }
      } else if (!ev.isTrusted || el !== node || href[0] === '#') {
        if (el.target === '_blank') g.open(el.href); else g.location.href = el.href;
      }
    } else if (tag === 'LABEL') {
      const c = el.control;
      if (c && c !== node && !c.contains(node)) { c.click(); c.focus(); }
    } else if (tag === 'SUMMARY') {
      const d = el.parentNode; d.open = !d.open;
      _macrotasks.push(() => d.dispatchEvent(new Event('toggle')));
    } else if (el.form) {
      if (type === 'reset') el.form.reset(); else if (type !== 'button') el.form.requestSubmit(el);
    }
    return ok;
  };
  const _activated = (el) => {
    for (; el && el.nodeType === 1; el = el.parentNode) {
      const t = el.tagName;
      if ((t === 'A' || t === 'AREA') && el.hasAttribute('href')) return el;
      if (t === 'BUTTON' || t === 'LABEL' || (t === 'INPUT' && /^(checkbox|radio|submit|image|reset)$/i.test(el.type))) return el;
      if (t === 'INPUT' || t === 'SELECT' || t === 'TEXTAREA') return null;
      if (t === 'SUMMARY' && el.parentNode && el.parentNode.tagName === 'DETAILS') return el;
    }
    return null;
  };
  const _radioGroup = (el) => {
    const form = el.form;
    return el.name ? el.getRootNode().querySelectorAll('input[type="radio" i]').filter((r) => r.name === el.name && r.form === form) : [];
  };
  Object.setPrototypeOf(Node.prototype, EventTarget.prototype);  // for instanceof; no per-node cost
  for (const [k, v] of Object.entries({ ELEMENT_NODE: 1, ATTRIBUTE_NODE: 2, TEXT_NODE: 3, CDATA_SECTION_NODE: 4, PROCESSING_INSTRUCTION_NODE: 7, COMMENT_NODE: 8, DOCUMENT_NODE: 9, DOCUMENT_TYPE_NODE: 10, DOCUMENT_FRAGMENT_NODE: 11, DOCUMENT_POSITION_DISCONNECTED: 1, DOCUMENT_POSITION_PRECEDING: 2, DOCUMENT_POSITION_FOLLOWING: 4, DOCUMENT_POSITION_CONTAINS: 8, DOCUMENT_POSITION_CONTAINED_BY: 16 })) Node[k] = Node.prototype[k] = v;
  class CharacterData extends Node {
    get data() { return __aib_get_text(this.__id); }
    set data(v) { __aib_set_text(this.__id, v == null ? '' : String(v)); }
    get nodeValue() { return this.data; } set nodeValue(v) { this.data = v; }
    get length() { return this.data.length; }
    appendData(s) { this.data += s; }
    replaceData(o, c, s) { const d = this.data; this.data = d.slice(0, o) + s + d.slice(o + c); }
    insertData(o, s) { this.replaceData(o, 0, s); }
    deleteData(o, c) { this.replaceData(o, c, ''); }
    substringData(o, c) { return this.data.substr(o, c); }
  }
  // Pages may call new Text(), new Comment() and new DocumentFragment(). _wrap() passes _OWN with an existing node's id.
  const _OWN = Symbol();
  const _newNode = (obj) => { _nodeCache.set(obj.__id, obj); };
  class Text extends CharacterData {
    constructor(data = '', own) { super(own === _OWN ? data : __aib_create_text(String(data))); if (own !== _OWN) _newNode(this); }
    get nodeName() { return '#text'; }
    get wholeText() { return this.data; }
    splitText(o) {
      const d = this.data, t = g.document.createTextNode(d.slice(o)), p = this.parentNode;
      this.data = d.slice(0, o);
      if (p) p.insertBefore(t, this.nextSibling);
      return t;
    }
  }
  class Comment extends CharacterData {
    constructor(data = '', own) { super(own === _OWN ? data : __aib_create_comment(String(data))); if (own !== _OWN) _newNode(this); }
    get nodeName() { return '#comment'; }
  }
  class DocumentFragment extends Node {
    constructor(id, own) { super(own === _OWN ? id : __aib_create_fragment()); if (own !== _OWN) _newNode(this); }
    get children() { return _els(__aib_children(this.__id, true)); }
    get childElementCount() { return __aib_children(this.__id, true).length; }
    get firstElementChild() { const c = __aib_children(this.__id, true); return c.length ? _wrap(c[0]) : null; }
    get lastElementChild() { const c = __aib_children(this.__id, true); return c.length ? _wrap(c[c.length - 1]) : null; }
    getElementById(id) { return _wrap(__aib_get_element_by_id(this.__id, String(id))); }
    querySelector(sel) { return _wrap(__aib_query_selector(this.__id, String(sel))); }
    querySelectorAll(sel) { return _nodes(__aib_query_selector_all(this.__id, String(sel))); }
    get innerHTML() { return __aib_get_inner_html(this.__id); }
    set innerHTML(v) { __aib_set_inner_html(this.__id, v == null ? '' : String(v)); if (_rt.upgradeSubtree) _rt.upgradeSubtree(this.__id); }
  }
  class ShadowRoot extends DocumentFragment {
    get mode() { const i = __aib_node_info(this.__id); return (i && i.shadowOpen) ? 'open' : 'closed'; }
    get host() { const i = __aib_node_info(this.__id); return i && i.shadowHost ? _wrap(i.shadowHost) : null; }
  }
  const _absUrl = (raw) => { const r = raw ? __aib_resolve_url(raw, undefined) : null; return r ? r.href : (raw || ''); };
  const _NS = { svg: 'http://www.w3.org/2000/svg', math: 'http://www.w3.org/1998/Math/MathML', html: 'http://www.w3.org/1999/xhtml' };
  class Element extends Node {
    get namespaceURI() {
      if (this.__ns) return this.__ns;
      for (let e = this; e; e = e.parentElement) {
        const t = e.localName;
        if (t === 'svg' || t === 'math') return _NS[t];
        if (t === 'foreignobject' && e !== this) break;
      }
      return _NS.html;
    }
    get prefix() { return null; }
    get outerText() { return this.innerText; } set outerText(v) { this.replaceWith(String(v)); }
    get clientTop() { return 0; } get clientLeft() { return 0; }
    // On the root element these mean the window.
    get scrollTop() { return this.tagName === 'HTML' ? g.scrollY : this._st || 0; }
    set scrollTop(v) { if (this.tagName === 'HTML') g.scrollTo(g.scrollX, v); else this._st = Math.max(0, +v || 0); }
    get scrollLeft() { return this._sl || 0; } set scrollLeft(v) { this._sl = Math.max(0, +v || 0); }
    scroll(x, y) { if (x && typeof x === 'object') { y = x.top; x = x.left; } if (x != null) this.scrollLeft = x; if (y != null) this.scrollTop = y; }
    scrollTo(x, y) { this.scroll(x, y); }
    scrollBy(x, y) { if (x && typeof x === 'object') { y = x.top; x = x.left; } this.scroll(this.scrollLeft + (+x || 0), this.scrollTop + (+y || 0)); }
    // SVG shapes are not measured.
    getBBox() { return this.getBoundingClientRect(); }
    getTotalLength() { return 0; } getPointAtLength() { return { x: 0, y: 0 }; }
    checkVisibility() { return !__aib_computed_style(this.__id).hidden; }
    getAttributeNode(k) { const v = this.getAttribute(k); return v == null ? null : new Attr(String(k), v); }
    setAttributeNode(a) { this.setAttribute(a.name, a.value); return null; }
    setAttributeNodeNS(a) { return this.setAttributeNode(a); }
    removeAttributeNode(a) { this.removeAttribute(a.name); return a; }
    getAttributeNS(_, k) { return this.getAttribute(k); }
    setAttributeNS(_, k, v) { this.setAttribute(k, v); }
    removeAttributeNS(_, k) { this.removeAttribute(k); }
    hasAttributeNS(_, k) { return this.hasAttribute(k); }
    hasAttributes() { return this.attributes.length > 0; }
    webkitMatchesSelector(sel) { return this.matches(sel); }
    attachInternals() { return { shadowRoot: this.shadowRoot, states: new Set(), form: null, setFormValue() {}, setValidity() {}, checkValidity: () => true, reportValidity: () => true }; }
    get tagName() { const i = __aib_node_info(this.__id); return i ? i.tagName : ''; }
    get nodeName() { return this.tagName; }
    get localName() { return this.tagName.toLowerCase(); }
    get id() { return __aib_get_attr(this.__id, 'id') || ''; }
    set id(v) { this.setAttribute('id', String(v)); }
    get className() { return __aib_get_attr(this.__id, 'class') || ''; }
    set className(v) { this.setAttribute('class', String(v)); }
    get classList() { return _makeClassList(this.__id); } set classList(v) { this.setAttribute('class', v); }
    get style() { return _makeStyleProxy(this.__id); } set style(v) { this.setAttribute('style', v); }
    get dataset() {
      const id = this.__id;
      const name = (prop) => 'data-' + _camelToKebab(prop);
      const get = (prop) => typeof prop === 'string' ? __aib_get_attr(id, name(prop)) : null;
      return new Proxy({}, {
        get(t, prop) { return get(prop) ?? t[prop]; },
        set(_, prop, val) { __aib_set_attr(id, name(String(prop)), String(val)); return true; },
        has(t, prop) { return get(prop) !== null || prop in t; },
        deleteProperty(_, prop) { if (get(prop) !== null) __aib_remove_attr(id, name(prop)); return true; },
        ownKeys() {
          return __aib_get_attrs(id).filter((a) => a.name.startsWith('data-'))
            .map((a) => a.name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase()));
        },
        getOwnPropertyDescriptor(_, prop) {
          const value = get(prop);
          return value === null ? undefined : { value, writable: true, enumerable: true, configurable: true };
        }
      });
    }
    get shadowRoot() { const i = __aib_node_info(this.__id); return (i && i.shadowRoot) ? _wrap(i.shadowRoot) : null; }
    attachShadow(init = { mode: 'open' }) {
      const open = !init || init.mode !== 'closed';
      const srId = __aib_attach_shadow(this.__id, open);
      if (!srId) throw new DOMException('Cannot attachShadow');
      return _wrap(srId);
    }
    get href() {
      const raw = __aib_get_attr(this.__id, 'href') || '';
      if (!raw) return '';
      const r = __aib_resolve_url(raw, undefined);
      return r ? r.href : raw;
    }
    set href(v) { this.setAttribute('href', String(v)); }
    get src() { return _absUrl(__aib_get_attr(this.__id, 'src')); }
    set src(v) { this.setAttribute('src', String(v)); }
    get type() { return __aib_get_attr(this.__id, 'type') || ''; }
    set type(v) { this.setAttribute('type', String(v)); }
    get name() { return __aib_get_attr(this.__id, 'name') || ''; }
    set name(v) { this.setAttribute('name', String(v)); }
    get value() { return __aib_get_value(this.__id); }
    set value(v) { __aib_set_value(this.__id, v == null ? '' : String(v)); }
    get checked() { return __aib_get_checked(this.__id); }
    set checked(v) { __aib_set_checked(this.__id, !!v); }
    get disabled() { return __aib_has_attr(this.__id, 'disabled'); }
    set disabled(v) { if (v) this.setAttribute('disabled', ''); else this.removeAttribute('disabled'); }
    get hidden() { return __aib_has_attr(this.__id, 'hidden'); }
    set hidden(v) { if (v) this.setAttribute('hidden', ''); else this.removeAttribute('hidden'); }
    get innerText() { return __aib_inner_text(this.__id); }
    set innerText(v) { __aib_set_text(this.__id, v == null ? '' : String(v)); }
    get innerHTML() { return __aib_get_inner_html(this.__id); }
    set innerHTML(v) { __aib_set_inner_html(this.__id, v == null ? '' : String(v)); if (_rt.upgradeSubtree) _rt.upgradeSubtree(this.__id); }
    get outerHTML() { return __aib_get_outer_html(this.__id); }
    set outerHTML(v) { if (this.parentNode) this.replaceWith(_wrap(__aib_parse_fragment(v == null ? '' : String(v)))); }
    get children() { return _els(__aib_children(this.__id, true)); }
    get childElementCount() { return __aib_children(this.__id, true).length; }
    get firstElementChild() { const c = __aib_children(this.__id, true); return c.length ? _wrap(c[0]) : null; }
    get lastElementChild() { const c = __aib_children(this.__id, true); return c.length ? _wrap(c[c.length - 1]) : null; }
    // One list per element, refilled on each read and shortened by removeAttribute. React empties
    // an element with "while (attributes.length) removeAttributeNode(attributes[0])".
    get attributes() {
      let m = this.__attrs;
      if (!m) {
        m = new NamedNodeMap();
        Object.defineProperty(m, '_el', { value: this });
        Object.defineProperty(this, '__attrs', { value: m });
      }
      m.length = 0;
      for (const a of __aib_get_attrs(this.__id)) m.push(new Attr(a.name, a.value));
      return m;
    }
    getAttributeNames() { return __aib_get_attrs(this.__id).map(a => a.name); }
    get contentEditable() { return __aib_get_attr(this.__id, 'contenteditable') ?? 'inherit'; }
    set contentEditable(v) { this.setAttribute('contenteditable', String(v)); }
    get isContentEditable() {
      const ce = (__aib_get_attr(this.__id, 'contenteditable') ?? '').toLowerCase();
      return this.hasAttribute('contenteditable') && (ce === '' || ce === 'true' || ce === 'plaintext-only');
    }
    get tabIndex() { const t = __aib_get_attr(this.__id, 'tabindex'); return t != null ? Number(t) : _canFocus(this) ? 0 : -1; }
    set tabIndex(v) { this.setAttribute('tabindex', String(v)); }
    get offsetWidth() { return __aib_computed_style(this.__id).hidden ? 0 : 120; }
    get offsetHeight() { return __aib_computed_style(this.__id).hidden ? 0 : 32; }
    get clientWidth() { return this.offsetWidth; }
    get clientHeight() { return this.offsetHeight; }
    insertAdjacentHTML(pos, html) {
      const frag = _wrap(__aib_parse_fragment(String(html)));
      const p = String(pos).toLowerCase();
      if (p === 'beforebegin') this.before(frag);
      else if (p === 'afterbegin') this.insertBefore(frag, this.firstChild);
      else if (p === 'beforeend') this.appendChild(frag);
      else if (p === 'afterend') this.after(frag);
    }
    insertAdjacentElement(pos, el) {
      if (!el) return null;
      const p = String(pos).toLowerCase();
      if (p === 'beforebegin') this.before(el);
      else if (p === 'afterbegin') this.insertBefore(el, this.firstChild);
      else if (p === 'beforeend') this.appendChild(el);
      else if (p === 'afterend') this.after(el);
      return el;
    }
    insertAdjacentText(pos, text) {
      const tn = g.document.createTextNode(String(text));
      const p = String(pos).toLowerCase();
      if (p === 'beforebegin') this.before(tn);
      else if (p === 'afterbegin') this.insertBefore(tn, this.firstChild);
      else if (p === 'beforeend') this.appendChild(tn);
      else if (p === 'afterend') this.after(tn);
    }
    getAttribute(k) { return __aib_get_attr(this.__id, String(k)); }
    setAttribute(k, v) {
      const old = this.__upgraded ? __aib_get_attr(this.__id, String(k)) : null;
      __aib_set_attr(this.__id, String(k), String(v));
      if (_added.size && _added.has(this.__id)) _runAdded();
      if (this.__upgraded && _observes(this, k)) {
        try { this.attributeChangedCallback(String(k), old, String(v)); } catch (e) { console.error(String(e)); }
      }
    }
    removeAttribute(k) {
      const old = __aib_get_attr(this.__id, String(k));
      __aib_remove_attr(this.__id, String(k));
      if (this.__attrs) {
        const i = this.__attrs.findIndex((a) => !__aib_has_attr(this.__id, a.name));
        if (i >= 0) this.__attrs.splice(i, 1);
      }
      if (this.__upgraded && _observes(this, k)) {
        try { this.attributeChangedCallback(String(k), old, null); } catch (e) { console.error(String(e)); }
      }
    }
    hasAttribute(k) { return __aib_has_attr(this.__id, String(k)); }
    toggleAttribute(k, force) {
      const has = this.hasAttribute(k), want = force === undefined ? !has : !!force;
      if (want) this.setAttribute(k, ''); else this.removeAttribute(k);
      return want;
    }
    matches(sel) { return __aib_matches(this.__id, String(sel)); }
    closest(sel) { let c = this; while (c && c.nodeType === 1) { if (c.matches(sel)) return c; c = c.parentElement; } return null; }
    querySelector(sel) { return _wrap(__aib_query_selector(this.__id, String(sel))); }
    querySelectorAll(sel) { return _nodes(__aib_query_selector_all(this.__id, String(sel))); }
    getElementsByTagName(t) { return _els(__aib_get_by_tag(this.__id, String(t))); }
    getElementsByTagNameNS(_, t) { return this.getElementsByTagName(t); }
    getElementsByClassName(c) { return _els(__aib_get_by_class(this.__id, String(c))); }
    click() { if (!__aib_is_control_disabled(this.__id)) this.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, composed: true })); }
    focus() { if (_canFocus(this)) _setFocus(this, false); } blur() { if (_focused === this) _setFocus(null, false); }
    scrollIntoView() {
      const r = this.getBoundingClientRect(), inside = (at, size, view) => at >= 0 && at + size <= view;
      const to = (at, size, view, now) => inside(at, size, view) ? now : now + at - Math.max(0, (view - size) / 2);
      const x = to(r.left, r.width, g.innerWidth, g.scrollX), y = to(r.top, r.height, g.innerHeight, g.scrollY);
      if (x !== g.scrollX || y !== g.scrollY) g.scrollTo(x, y);
    }
    setPointerCapture(pid) { if (!this._ptrCaps) this._ptrCaps = new Set(); this._ptrCaps.add(pid | 0); }
    releasePointerCapture(pid) { if (this._ptrCaps) this._ptrCaps.delete(pid | 0); }
    hasPointerCapture(pid) { return !!(this._ptrCaps && this._ptrCaps.has(pid | 0)); }
    animate(keyframes, opts) {
      let _done = null;
      const anim = {
        playState: 'finished',
        keyframes: keyframes || [],
        options: typeof opts === 'number' ? { duration: opts } : (opts || {}),
        finished: new Promise(r => { _done = r; }),
        play() { this.playState = 'running'; },
        pause() { this.playState = 'paused'; },
        cancel() { this.playState = 'idle'; if (_done) { const fn = _done; _done = null; fn(this); } },
        finish() { this.playState = 'finished'; if (_done) { const fn = _done; _done = null; fn(this); } },
      };
      if (!g.__aib_anims) g.__aib_anims = [];
      g.__aib_anims.push(anim);
      g.queueMicrotask(() => anim.finish());
      return anim;
    }
    getAnimations() { return (g.__aib_anims || []).slice(); }
    getBoundingClientRect() {
      const r = __aib_layout_rect(this.__id);
      return { top: r.top, left: r.left, right: r.right, bottom: r.bottom, width: r.width, height: r.height, x: r.x, y: r.y };
    }
    getClientRects() { const r = this.getBoundingClientRect(); return (r.width > 0 || r.height > 0) ? [r] : []; }
    get offsetWidth() { return Math.round(__aib_layout_rect(this.__id).width); }
    get offsetHeight() { return Math.round(__aib_layout_rect(this.__id).height); }
    get offsetLeft() { return Math.round(__aib_layout_rect(this.__id).left); }
    get offsetTop() { return Math.round(__aib_layout_rect(this.__id).top); }
    get offsetParent() { const oid = __aib_layout_rect(this.__id).offsetParentId; return oid ? _wrap(oid) : null; }
    // On the root element these mean the window, not the element.
    get clientWidth() { return this.tagName === 'HTML' ? g.innerWidth : this.offsetWidth; }
    get clientHeight() { return this.tagName === 'HTML' ? g.innerHeight : this.offsetHeight; }
    get scrollWidth() { return Math.round(__aib_layout_rect(this.__id).scrollWidth); }
    get scrollHeight() { return Math.round(this.tagName === 'HTML' ? __aib_page_height() : __aib_layout_rect(this.__id).scrollHeight); }
  }
  const _observes = (el, k) => typeof el.attributeChangedCallback === 'function' && [...(el.constructor.observedAttributes || [])].includes(String(k).toLowerCase());
  Element.prototype[Symbol.toStringTag] = 'HTMLElement';
  // Properties that only mirror an attribute.
  const _mirror = (C, names, bool) => {
    for (const n of names.split(' ')) {
      const [p, a = p.toLowerCase()] = n.split(':');
      Object.defineProperty(C.prototype, p, {
        configurable: true, enumerable: true,
        get() { return bool ? __aib_has_attr(this.__id, a) : (__aib_get_attr(this.__id, a) || ''); },
        set(v) { if (!bool) this.setAttribute(a, String(v)); else if (v) this.setAttribute(a, ''); else this.removeAttribute(a); }
      });
    }
  };
  _mirror(Element, 'title lang dir slot rel alt target media integrity nonce accessKey htmlFor:for srcset sizes loading download role inputMode enterKeyHint autocomplete');
  _mirror(Element, 'inert autofocus draggable open', true);
  for (const n of ['Label', 'Hidden', 'Expanded', 'Selected', 'Checked', 'Disabled', 'Pressed', 'Current']) {
    const a = 'aria-' + n.toLowerCase();
    Object.defineProperty(Element.prototype, 'aria' + n, {
      configurable: true, enumerable: true, get() { return this.getAttribute(a); },
      set(v) { if (v == null) this.removeAttribute(a); else this.setAttribute(a, v); }
    });
  }
  for (const t of 'click change input submit keydown keyup focus blur load error scroll mousedown mouseup mouseover mouseout'.split(' ')) Element.prototype['on' + t] = null;
  class HTMLElement extends Element {}
  class HTMLScriptElement extends HTMLElement {
    get text() { return this.textContent; } set text(v) { this.textContent = v; }
    set textContent(v) { __aib_set_text(this.__id, v == null ? '' : String(v)); if (_added.size) _runAdded(); }
    get textContent() { return __aib_get_text(this.__id); }
    get async() { return this._async ?? this.hasAttribute('async'); }
    set async(v) { this._async = !!v; if (v) this.setAttribute('async', ''); else this.removeAttribute('async'); }
    static supports(t) { return ['classic', 'module', 'importmap'].includes(t); }
  }
  _mirror(HTMLScriptElement, 'defer noModule', true);
  _mirror(HTMLScriptElement, 'crossOrigin charset');
  class HTMLLinkElement extends HTMLElement {
    get relList() { return _makeClassList(this.__id, 'rel'); } set relList(v) { this.setAttribute('rel', v); }
    get sheet() { return null; }
  }
  _mirror(HTMLLinkElement, 'as crossOrigin hreflang');
  _mirror(HTMLLinkElement, 'disabled', true);
  // Rules added through style.sheet are written into the element, so they survive a stylesheet reload.
  class HTMLStyleElement extends HTMLElement {
    get sheet() {
      if (this._sheet) return this._sheet;
      if (!this.isConnected) return null;
      const el = this, first = this.textContent;
      const rules = first ? [{ cssText: first }] : [];
      let queued = false;
      const sync = () => { if (!queued) { queued = true; g.queueMicrotask(() => { queued = false; __aib_set_text(el.__id, rules.map((r) => r.cssText).join('\n')); }); } };
      return this._sheet = {
        ownerNode: el, cssRules: rules, rules, disabled: false, href: null, type: 'text/css',
        insertRule(text, i = 0) { rules.splice(i, 0, { cssText: String(text) }); sync(); return i; },
        deleteRule(i) { rules.splice(i, 1); sync(); }
      };
    }
  }
  class HTMLMetaElement extends HTMLElement {}
  _mirror(HTMLMetaElement, 'content httpEquiv:http-equiv charset');
  class HTMLLabelElement extends HTMLElement {
    get control() {
      const id = this.getAttribute('for'), q = 'input:not([type="hidden" i]),select,textarea,button,meter,output,progress';
      const c = id === null ? this.querySelector(q) : this.getRootNode().getElementById(id);
      return c && c.matches(q) ? c : null;
    }
    get form() { const c = this.control; return c ? c.form ?? null : null; }
  }
  class HTMLDialogElement extends HTMLElement {
    show() { this.open = true; } showModal() { this.open = true; }
    close(v) { if (v !== undefined) this.returnValue = v; this.open = false; this.dispatchEvent(new Event('close')); }
  }
  class HTMLSlotElement extends HTMLElement {
    assignedNodes() { const h = this.getRootNode().host; return h ? h.childNodes.filter((n) => ((n.getAttribute && n.getAttribute('slot')) || '') === this.name) : []; }
    assignedElements() { return this.assignedNodes().filter((n) => n.nodeType === 1); }
  }
  const _kids = (el, ...tags) => [...el.children].filter((c) => tags.includes(c.tagName));
  class HTMLTableElement extends HTMLElement {
    get tHead() { return _kids(this, 'THEAD')[0] || null; }
    get tFoot() { return _kids(this, 'TFOOT')[0] || null; }
    get caption() { return _kids(this, 'CAPTION')[0] || null; }
    get tBodies() { return _kids(this, 'TBODY'); }
    get rows() { return [..._kids(this, 'THEAD'), ..._kids(this, 'TBODY'), ..._kids(this, 'TFOOT')].flatMap((x) => _kids(x, 'TR')).concat(_kids(this, 'TR')); }
  }
  class HTMLTableSectionElement extends HTMLElement { get rows() { return _kids(this, 'TR'); } }
  class HTMLTableRowElement extends HTMLElement {
    get cells() { return _kids(this, 'TD', 'TH'); }
    get sectionRowIndex() { const p = this.parentNode; return p ? _kids(p, 'TR').findIndex((r) => r.__id === this.__id) : -1; }
    get rowIndex() { const t = this.closest('table'); return t ? t.rows.findIndex((r) => r.__id === this.__id) : -1; }
  }
  class HTMLTableCellElement extends HTMLElement {
    get cellIndex() { const p = this.parentNode; return p && p.cells ? p.cells.findIndex((c) => c.__id === this.__id) : -1; }
    get colSpan() { return parseInt(this.getAttribute('colspan'), 10) || 1; } set colSpan(v) { this.setAttribute('colspan', String(v)); }
    get rowSpan() { return parseInt(this.getAttribute('rowspan'), 10) || 1; } set rowSpan(v) { this.setAttribute('rowspan', String(v)); }
  }
  let _focused = null;
  const _canFocus = (el) => {
    const t = el.tagName;
    if (/^(INPUT|SELECT|TEXTAREA|BUTTON)$/.test(t)) return !el.hasAttribute('disabled') && el.type !== 'hidden';
    return ((t === 'A' || t === 'AREA') && el.hasAttribute('href')) || t === 'IFRAME' || t === 'SUMMARY' ||
      el.hasAttribute('tabindex') || el.isContentEditable;
  };
  const _setFocus = (el, trusted) => {
    const old = _focused;
    if (old === el) return;
    _focused = el;
    __aib_set_focus(el ? el.__id : 0);
    const fire = (target, type, other) => {
      const ev = new FocusEvent(type, { bubbles: type.length > 5, composed: true, relatedTarget: other });
      ev.isTrusted = trusted; target.dispatchEvent(ev);
    };
    if (old && old.isConnected) { fire(old, 'blur', el); fire(old, 'focusout', el); }
    if (el && _focused === el) { fire(el, 'focus', old); fire(el, 'focusin', old); }
  };
  // Text typed by a CDP client, as [start, end) of what it replaces; `text` null is a key instead.
  const _type = (el, text, key) => {
    const box = /^(INPUT|TEXTAREA)$/.test(el.tagName);
    if ((!box && !el.isContentEditable) || (box && (el.readOnly || el.hasAttribute('disabled')))) return false;
    const v = box ? el.value : el.textContent;
    let [s, e] = _selection(el, v);
    if (text === null) {
      const left = s - (/[\uDC00-\uDFFF]/.test(v[s - 1] || '') ? 2 : 1), right = e + (/[\uD800-\uDBFF]/.test(v[e] || '') ? 2 : 1);
      const move = { SelectAll: [0, v.length], Home: [0, 0], End: [v.length, v.length],
        ArrowLeft: s < e ? [s, s] : [left, left], ArrowRight: s < e ? [e, e] : [right, right] }[key];
      if (move) { el._sel = move.map(n => Math.max(0, Math.min(n, v.length))); return true; }
      if (s === e) { if (key === 'Backspace') s = Math.max(0, left); else e = Math.min(v.length, right); }
      if (s === e) return true;
    }
    const inputType = text !== null ? 'insertText' : key === 'Backspace' ? 'deleteContentBackward' : 'deleteContentForward';
    const fire = (type, cancelable) => {
      const ev = new InputEvent(type, { bubbles: true, cancelable, composed: true, data: text, inputType });
      ev.isTrusted = true; return el.dispatchEvent(ev);
    };
    if (!fire('beforeinput', true)) return true;
    const next = v.slice(0, s) + (text || '') + v.slice(e);
    if (box) __aib_set_value(el.__id, next); else el.textContent = next;
    el._sel = [s + (text || '').length, s + (text || '').length];
    fire('input', false);
    g.__aib_dispatch(el.__id, 'change', '', true);
    return true;
  };
  // Where the cursor is: at the end unless a script or a key moved it.
  const _selection = (el, v) => el._sel && el._sel[1] <= v.length ? el._sel : [v.length, v.length];
  const _TextSelection = (C) => {
    const at = (i) => ({ get() { return _selection(this, this.value)[i]; }, set(n) { const s = [..._selection(this, this.value)]; s[i] = n; this.setSelectionRange(...s); } });
    Object.defineProperties(C.prototype, { selectionStart: at(0), selectionEnd: at(1), selectionDirection: { value: 'none' } });
    C.prototype.setSelectionRange = function(s, e) { const n = this.value.length; e = Math.min(e, n); this._sel = [Math.min(s, e), e]; };
    C.prototype.select = function() { this._sel = [0, this.value.length]; this.dispatchEvent(new Event('select', { bubbles: true })); };
  };
  class _FormControlElement extends HTMLElement {
    get form() { const fid = __aib_find_form(this.__id); return fid ? _wrap(fid) : null; }
    get validity() { return __aib_validate_field(this.__id); }
    get validationMessage() { return __aib_validate_field(this.__id).validationMessage || ''; }
    checkValidity() { return !!__aib_validate_field(this.__id).valid; }
    reportValidity() { return this.checkValidity(); }
    setCustomValidity(msg) { __aib_set_custom_validity(this.__id, String(msg ?? '')); }
    get required() { return __aib_has_attr(this.__id, 'required'); }
    set required(v) { if (v) this.setAttribute('required', ''); else this.removeAttribute('required'); }
    get readOnly() { return __aib_has_attr(this.__id, 'readonly'); }
    set readOnly(v) { if (v) this.setAttribute('readonly', ''); else this.removeAttribute('readonly'); }
    get placeholder() { return __aib_get_attr(this.__id, 'placeholder') || ''; }
    set placeholder(v) { this.setAttribute('placeholder', String(v)); }
    get pattern() { return __aib_get_attr(this.__id, 'pattern') || ''; }
    set pattern(v) { this.setAttribute('pattern', String(v)); }
    get min() { return __aib_get_attr(this.__id, 'min') || ''; }
    set min(v) { this.setAttribute('min', String(v)); }
    get max() { return __aib_get_attr(this.__id, 'max') || ''; }
    set max(v) { this.setAttribute('max', String(v)); }
    get step() { return __aib_get_attr(this.__id, 'step') || ''; }
    set step(v) { this.setAttribute('step', String(v)); }
    get minLength() { const x = __aib_get_attr(this.__id, 'minlength'); return x != null ? Number(x) : -1; }
    set minLength(v) { this.setAttribute('minlength', String(v)); }
    get maxLength() { const x = __aib_get_attr(this.__id, 'maxlength'); return x != null ? Number(x) : -1; }
    set maxLength(v) { this.setAttribute('maxlength', String(v)); }
    get multiple() { return __aib_has_attr(this.__id, 'multiple'); }
    set multiple(v) { if (v) this.setAttribute('multiple', ''); else this.removeAttribute('multiple'); }
    get defaultValue() { return __aib_get_attr(this.__id, 'value') || ''; }
    set defaultValue(v) { this.setAttribute('value', String(v)); }
    get defaultChecked() { return __aib_has_attr(this.__id, 'checked'); }
    set defaultChecked(v) { this.toggleAttribute('checked', !!v); }
  }
  class HTMLInputElement extends _FormControlElement {
    get value() { return __aib_get_value(this.__id); }
    set value(v) { __aib_set_value(this.__id, v == null ? '' : String(v)); }
    get checked() { return __aib_get_checked(this.__id); }
    set checked(v) { __aib_set_checked(this.__id, !!v); }
    get valueAsNumber() {
      const v = this.value, t = this.type.toLowerCase();
      return v === '' ? NaN : t === 'date' || t === 'month' ? Date.parse(v) : t === 'number' || t === 'range' ? Number(v) : NaN;
    }
    set valueAsNumber(v) { this.value = this.type.toLowerCase() === 'date' ? new Date(v).toISOString().slice(0, 10) : String(v); }
    get valueAsDate() { const n = /^(date|month)$/i.test(this.type) ? this.valueAsNumber : NaN; return Number.isNaN(n) ? null : new Date(n); }
    set valueAsDate(d) { this.value = d ? d.toISOString().slice(0, this.type.toLowerCase() === 'month' ? 7 : 10) : ''; }
    stepUp(n = 1) { this.value = String((Number(this.value) || 0) + n * (Number(this.step) || 1)); }
    stepDown(n = 1) { this.stepUp(-n); }
  }
  class HTMLButtonElement extends _FormControlElement {}
  class HTMLOptionElement extends HTMLElement {
    get value() { const a = __aib_get_attr(this.__id, 'value'); return a != null ? a : this.textContent.trim(); }
    set value(v) { this.setAttribute('value', String(v)); }
    get text() { return this.textContent.trim(); }
    set text(v) { this.textContent = v; }
    get label() { return __aib_get_attr(this.__id, 'label') || this.text; }
    set label(v) { this.setAttribute('label', String(v)); }
    get defaultSelected() { return __aib_has_attr(this.__id, 'selected'); }
    set defaultSelected(v) { this.toggleAttribute('selected', !!v); }
    get selected() { return __aib_get_option_selected(this.__id); }
    set selected(v) { __aib_set_option_selected(this.__id, !!v); }
  }
  class HTMLSelectElement extends _FormControlElement {
    get value() { return __aib_get_value(this.__id); }
    set value(v) { __aib_set_value(this.__id, v == null ? '' : String(v)); }
    get length() { return this.options.length; }
    item(i) { return this.options.item(i); }
    add(o, before = null) {
      const at = typeof before === 'number' ? this.options[before] : before;
      if (at) at.parentNode.insertBefore(o, at); else this.appendChild(o);
    }
    remove(i) { if (i === undefined) super.remove(); else if (this.options[i]) this.options[i].remove(); }
    get options() { return _els(__aib_get_by_tag(this.__id, 'option')); }
    get selectedOptions() { return this.options.filter(o => o.selected); }
    get selectedIndex() {
      const opts = this.options, idx = opts.findIndex(o => o.selected);
      return idx >= 0 ? idx : (opts.length > 0 && !this.multiple ? 0 : -1);
    }
    set selectedIndex(idx) { const opts = this.options; for (let i = 0; i < opts.length; i++) opts[i].selected = (i === idx); }
  }
  class HTMLTextAreaElement extends _FormControlElement {
    get value() { return __aib_get_value(this.__id); }
    set value(v) { __aib_set_value(this.__id, v == null ? '' : String(v)); }
    get defaultValue() { return this.textContent; }
    set defaultValue(v) { this.textContent = v; }
  }
  _TextSelection(HTMLInputElement); _TextSelection(HTMLTextAreaElement);
  class HTMLAnchorElement extends HTMLElement { toString() { return this.href; } }
  for (const p of ['protocol', 'host', 'hostname', 'port', 'pathname', 'search', 'hash', 'origin']) {
    Object.defineProperty(HTMLAnchorElement.prototype, p, {
      configurable: true, enumerable: true,
      get() { const r = __aib_resolve_url(this.getAttribute('href') || '', undefined); return r && this.hasAttribute('href') ? r[p] : ''; },
      set(v) { const u = new g.URL(this.href); u[p] = v; this.href = u.href; }
    });
  }
  class HTMLFormElement extends HTMLElement {
    get elements() { return _els(__aib_form_controls(this.__id)); }
    get action() { return __aib_get_attr(this.__id, 'action') || g.location.href; }
    set action(v) { this.setAttribute('action', String(v)); }
    get method() { return (__aib_get_attr(this.__id, 'method') || 'get').toLowerCase(); }
    set method(v) { this.setAttribute('method', String(v)); }
    get enctype() { return __aib_get_attr(this.__id, 'enctype') || 'application/x-www-form-urlencoded'; }
    set enctype(v) { this.setAttribute('enctype', String(v)); }
    get noValidate() { return __aib_has_attr(this.__id, 'novalidate'); }
    set noValidate(v) { if (v) this.setAttribute('novalidate', ''); else this.removeAttribute('novalidate'); }
    checkValidity() { return !!__aib_validate_form(this.__id); }
    reportValidity() { return this.checkValidity(); }
    reset() { __aib_reset_form(this.__id); this.dispatchEvent(new Event('reset', { bubbles: true, cancelable: true })); }
    submit() { __aib_request_form_submit(this.__id, 0); }
    requestSubmit(submitter) {
      if (!this.noValidate && !this.checkValidity()) return;
      const ev = new SubmitEvent('submit', { bubbles: true, cancelable: true, submitter: submitter || null });
      if (this.dispatchEvent(ev)) __aib_request_form_submit(this.__id, submitter && submitter.__id ? submitter.__id : 0);
    }
  }
  _named(HTMLFormElement, (form, p) => form.__id && !_isIndex(p) ? form.elements.namedItem(p) : undefined);
  class HTMLTemplateElement extends HTMLElement {
    get content() { return _wrap(__aib_template_content(this.__id)); }
  }
  class HTMLCanvasElement extends HTMLElement {
    get width() { const v = parseInt(__aib_get_attr(this.__id, 'width') || '', 10); return Number.isFinite(v) && v >= 0 ? v : 300; }
    set width(v) { const nv = Math.max(0, parseInt(v, 10) || 0); __aib_set_attr(this.__id, 'width', String(nv)); __aib_canvas_resize(this.__id, nv || 1, this.height || 1); }
    get height() { const v = parseInt(__aib_get_attr(this.__id, 'height') || '', 10); return Number.isFinite(v) && v >= 0 ? v : 150; }
    set height(v) { const nv = Math.max(0, parseInt(v, 10) || 0); __aib_set_attr(this.__id, 'height', String(nv)); __aib_canvas_resize(this.__id, this.width || 1, nv || 1); }
    toDataURL() { __aib_canvas_init(this.__id, this.width, this.height, this._ctxType || '2d'); return __aib_canvas_to_data_url(this.__id); }
    toBlob(cb, type) {
      if (typeof cb !== 'function') return;
      __aib_canvas_init(this.__id, this.width, this.height, this._ctxType || '2d');
      const ab = __aib_canvas_to_png_bytes(this.__id);
      g.__aib_load_ext(4);
      g.queueMicrotask(() => cb(new g.Blob([new Uint8Array(ab)], { type: type || 'image/png' })));
    }
    getContext(type, opts) {
      const t = String(type || '2d').toLowerCase();
      if (!this._ctxStub || (this._ctxType && this._ctxType !== t)) {
        this._ctxType = t;
        __aib_load_ext(5);
        this._ctxStub = _rt.createCanvasCtx(this, t, opts);
      }
      return this._ctxStub;
    }
  }
  class HTMLIFrameElement extends HTMLElement {}
  class HTMLImageElement extends HTMLElement {
    set src(v) { if (v) __aib_block_asset(); __aib_set_attr(this.__id, 'src', String(v || '')); }
    get src() { return _absUrl(__aib_get_attr(this.__id, 'src')); }
    get complete() { return true; } get naturalWidth() { return 0; } get naturalHeight() { return 0; }
    get width() { return parseInt(this.getAttribute('width'), 10) || this.offsetWidth; } set width(v) { this.setAttribute('width', String(v)); }
    get height() { return parseInt(this.getAttribute('height'), 10) || this.offsetHeight; } set height(v) { this.setAttribute('height', String(v)); }
    get currentSrc() { return this.src; } decode() { return Promise.resolve(); }
  }
  class VTTCue {
    constructor(startTime, endTime, text) { this.startTime = +startTime || 0; this.endTime = +endTime || 0; this.text = String(text || ''); }
  }
  class HTMLMediaElement extends HTMLElement {
    constructor(id) {
      super(id);
      this.currentTime = 0; this.duration = NaN; this.paused = true; this.ended = false;
      this.muted = false; this.volume = 1; this.readyState = 0; this.networkState = 0;
      this.textTracks = [];
    }
    set src(v) { __aib_set_attr(this.__id, 'src', String(v || '')); this.readyState = v ? 1 : 0; this.networkState = v ? 1 : 0; }
    get src() { return __aib_get_attr(this.__id, 'src') || ''; }
    canPlayType(type) {
      const t = String(type || '').toLowerCase();
      if (/^(audio|video)\/(mp4|webm|ogg|mpeg|mp3|wav|x-wav|flac|aac)/.test(t)) return 'probably';
      if (t.includes('mpegurl') || t.includes('dash+xml')) return 'maybe';
      return '';
    }
    play() {
      this.paused = false; this.ended = false; this.readyState = Math.max(this.readyState, 2);
      const ev = new Event('play'); this.dispatchEvent(ev);
      const pe = new Event('playing'); this.dispatchEvent(pe);
      return Promise.resolve();
    }
    pause() { this.paused = true; this.dispatchEvent(new Event('pause')); }
    load() { this.currentTime = 0; this.paused = true; this.ended = false; this.readyState = this.src ? 1 : 0; this.dispatchEvent(new Event('loadstart')); }
    addTextTrack(kind, label, language) {
      const cues = [];
      const tr = { kind: String(kind || 'subtitles'), label: String(label || ''), language: String(language || ''), mode: 'showing', cues,
        addCue(c) { cues.push(c); },
        removeCue(c) { const i = cues.indexOf(c); if (i >= 0) cues.splice(i, 1); } };
      this.textTracks.push(tr);
      return tr;
    }
  }
  class HTMLAudioElement extends HTMLMediaElement {}
  class HTMLVideoElement extends HTMLMediaElement {
    get videoWidth() { return parseInt(__aib_get_attr(this.__id, 'width') || '0', 10) || 0; }
    get videoHeight() { return parseInt(__aib_get_attr(this.__id, 'height') || '0', 10) || 0; }
  }

  class Document extends Node {
    get nodeName() { return '#document'; }
    get parentNode() { return null; } get nextSibling() { return null; } get previousSibling() { return null; }
    get ownerDocument() { return null; } get isConnected() { return true; }
    get textContent() { return null; } set textContent(v) {}
    get childNodes() { return NodeList.of(this.documentElement); } get children() { return HTMLCollection.of(this.documentElement); }
    get firstChild() { return this.documentElement; } get lastChild() { return this.documentElement; }
    get firstElementChild() { return this.documentElement; } get lastElementChild() { return this.documentElement; }
    get childElementCount() { return 1; }
    getRootNode() { return this; }
    appendChild(n) { return this.documentElement.appendChild(n); }
    cloneNode() { return this.implementation.createHTMLDocument(''); }
  }
  class HTMLDocument extends Document {}
  _rt.dom = { HTMLDocument, _nodes, _els, _markScripts };

  const _tagCls = {
    __proto__: null, INPUT: HTMLInputElement, TABLE: HTMLTableElement, THEAD: HTMLTableSectionElement, TBODY: HTMLTableSectionElement,
    TFOOT: HTMLTableSectionElement, TR: HTMLTableRowElement, TD: HTMLTableCellElement, TH: HTMLTableCellElement,
    BUTTON: HTMLButtonElement, SELECT: HTMLSelectElement, OPTION: HTMLOptionElement, TEXTAREA: HTMLTextAreaElement,
    A: HTMLAnchorElement, FORM: HTMLFormElement, TEMPLATE: HTMLTemplateElement, CANVAS: HTMLCanvasElement,
    IFRAME: HTMLIFrameElement, IMG: HTMLImageElement, AUDIO: HTMLAudioElement, VIDEO: HTMLVideoElement,
    SCRIPT: HTMLScriptElement, LINK: HTMLLinkElement, STYLE: HTMLStyleElement, META: HTMLMetaElement,
    DIALOG: HTMLDialogElement, SLOT: HTMLSlotElement, LABEL: HTMLLabelElement
  };
  function _wrap(id) {
    if (id === 0 || id == null) return null;
    if (_nodeCache.has(id)) return _nodeCache.get(id);
    const info = __aib_node_info(id);
    if (!info) return null;
    let obj;
    if (info.isShadow) obj = new ShadowRoot(id, _OWN);
    else if (info.isFragment) obj = new DocumentFragment(id, _OWN);
    else if (info.nodeType === 3) obj = new Text(id, _OWN);
    else if (info.nodeType === 8) obj = new Comment(id, _OWN);
    else {
      obj = new (_tagCls[info.tagName] || HTMLElement)(id);
    }
    _nodeCache.set(id, obj);
    return obj;
  }
  _rt._wrap = _wrap;

  function CustomHTMLElement() {
    let id = _rt.constructingCustomElId;
    _rt.constructingCustomElId = 0;
    if (!id && _rt.customTagOf) { const t = _rt.customTagOf(new.target); if (t) id = __aib_create_element(t); }
    if (id) {
      const obj = _wrap(id);
      Object.setPrototypeOf(obj, new.target.prototype);
      obj.__upgraded = true;
      return obj;
    }
    return new Element(0);
  }
  CustomHTMLElement.prototype = HTMLElement.prototype;

  g.__aib_deliver_mutations = () => _rt.deliverMutations ? _rt.deliverMutations() : false;
  g.__aib_resolve_fetch = (id, r) => _rt.resolveFetch ? _rt.resolveFetch(id, r) : undefined;
  g.fetch = function(input, init) { __aib_load_ext(1); return g.fetch(input, init); };

  // Document and window share one listener list.
  function _fireRoot(ev) {
    ev.target = ev.currentTarget = g.document;
    const m = _listeners.get(0), arr = m && m.get(ev.type);
    if (arr) for (const e of [...arr]) {
      if (e.once) g.document.removeEventListener(ev.type, e.fn);
      try { _callL(e.fn, g.document, ev); } catch (err) { console.error(String(err)); }
      if (ev._stopImm) return !ev.defaultPrevented;
    }
    _callProp(g.document, ev);
    const body = ev.type === 'load' ? g.document.body : null;
    if (!_callProp(g, ev) && body && !_callProp(body, ev)) {
      const inline = body.getAttribute('onload');
      if (inline) try { (new Function('event', inline)).call(g, ev); } catch (err) { console.error(String(err)); }
    }
    return !ev.defaultPrevented;
  }

  let _pointer = [0, 0];  // where a CDP client's mouse is
  g.__aib_dispatch = function(id, type, key, isTrusted, submitterId = 0) {
    if (type === 'focus') { _setFocus(_wrap(id), true); return true; }
    if (type === 'aib:pointer') { _pointer = key.split(' ').map(Number); return true; }
    if (type === 'aib:type') return _type(_wrap(id), key);
    if (type === 'aib:key') return _type(_wrap(id), null, key);
    let ev;
    if (type === 'keydown' || type === 'keyup' || type === 'keypress') ev = new KeyboardEvent(type, { bubbles: true, cancelable: true, composed: true, key });
    else if (type === 'input' || type === 'beforeinput') ev = new InputEvent(type, { bubbles: true, cancelable: true, composed: true });
    else if (type === 'submit') ev = new SubmitEvent(type, { bubbles: true, cancelable: true, composed: true, submitter: submitterId ? _wrap(submitterId) : null });
    else if (type === 'focus' || type === 'blur' || type === 'focusin' || type === 'focusout') ev = new FocusEvent(type, { bubbles: type === 'focusin' || type === 'focusout', cancelable: false, composed: true });
    else if (type === 'click' || /^(mouse|pointer)/.test(type)) ev = new MouseEvent(type, { bubbles: true, cancelable: true, composed: true, clientX: _pointer[0], clientY: _pointer[1] });
    else ev = new Event(type, { bubbles: true, cancelable: true, composed: true });
    ev.isTrusted = !!isTrusted;
    if (id === 0) return _fireRoot(ev);
    const el = _wrap(id);
    return el ? el.dispatchEvent(ev) : true;
  };

  let _rafRanThisCycle = 0;
  g.__aib_reset_settle_budgets = function() {
    _rafRanThisCycle = 0;
    for (const t of _timers) t._ranInSettle = false;
  };
  g.__aib_drain_macrotasks = function(nowMs) {
    let ran = false;
    while (_macrotasks.length > 0) {
      const fn = _macrotasks.shift();
      try { fn(); } catch (e) { console.error(String(e)); }
      ran = true;
    }
    for (let i = 0; i < _timers.length; ) {
      const t = _timers[i];
      if (t.cancelled) { _timers.splice(i, 1); continue; }
      if (t.raf && _rafRanThisCycle >= 2) { i++; continue; }
      if (t.interval && t._ranInSettle) { i++; continue; }
      if (t.due <= nowMs) {
        _timers.splice(i, 1);
        if (t.raf) _rafRanThisCycle++;
        if (t.interval) _timers.push({ ...t, due: nowMs + t.delay, _ranInSettle: true });
        try { t.fn(); } catch (e) { console.error(String(e)); }
        ran = true;
      } else i++;
    }
    return ran;
  };
  // One animation frame for callbacks over the cap above. Its clock moves 16 ms, so animations can finish without a wait.
  let _frameTime = 0;
  g.__aib_run_frame = function() {
    const due = _timers.filter((t) => t.raf && !t.cancelled);
    if (!due.length) return false;
    _frameTime = Math.max(__aib_now_ms(), _frameTime + 16);
    for (const t of due) {
      if (t.cancelled) continue;
      t.cancelled = true;
      try { t.fn(); } catch (e) { console.error(String(e)); }
    }
    return true;
  };
  g.__aib_has_immediate_tasks = function(nowMs) {
    if (_macrotasks.length > 0) return true;
    for (const t of _timers) {
      if (t.cancelled || t.interval) continue;
      if (t.raf && _rafRanThisCycle >= 2) continue;
      if (t.due <= nowMs + 250) return true;
    }
    return false;
  };
  g.__aib_has_pending_timers = function() {
    if (_macrotasks.length > 0) return true;
    for (const t of _timers) {
      if (t.cancelled || t.interval) continue;
      if (t.raf && _rafRanThisCycle >= 2) continue;
      return true;
    }
    return false;
  };

  // A parsed document inherits from the page's. DOMPurify calls the page's methods on one with .call().
  const _separate = (d) => !!d && d.__separate === true;
  g.document = {
    nodeType: 9, readyState: 'interactive', defaultView: g, contentType: 'text/html', charset: 'UTF-8', inputEncoding: 'UTF-8',
    doctype: { name: 'html', nodeType: 10, nodeName: 'html', publicId: '', systemId: '' }, designMode: 'off',
    fullscreenElement: null, fullscreenEnabled: false, pointerLockElement: null, timeline: { get currentTime() { return __aib_now_ms(); } },
    get scrollingElement() { return this.documentElement; }, get baseURI() { return __aib_resolve_url('', undefined)?.href ?? g.location.href; },
    get dir() { return this.documentElement.dir; }, set dir(v) { this.documentElement.dir = v; },
    get lastModified() { return new Date().toLocaleString('en-US'); },
    get implementation() { __aib_load_ext(6); return _rt.dom.implementation; },
    get embeds() { return _els(__aib_get_by_tag(0, 'embed')); }, get anchors() { return _els(__aib_query_selector_all(0, 'a[name]')); },
    hasFocus() { return true; }, getSelection() { return g.getSelection(); },
    open() { if (!g.document.currentScript) _rt.opened = ''; return this; },
    close() {
      const html = _rt.opened; _rt.opened = null;
      if (!html) return;
      const root = g.document.documentElement;
      root.innerHTML = html;
      _markScripts(root); _runAdded();
      __aib_document_rewritten();
    },
    createAttribute(n) { return new Attr(String(n).toLowerCase(), ''); }, createAttributeNS(_, n) { return new Attr(String(n), ''); },
    get documentElement() { return _wrap(__aib_doc_root_ids().html); },
    get head() { return _wrap(__aib_doc_root_ids().head); },
    get body() { return _wrap(__aib_doc_root_ids().body); },
    get title() { return __aib_get_title(); }, set title(v) { __aib_set_title(String(v)); },
    get cookie() { return __aib_get_cookie(); }, set cookie(v) { __aib_set_cookie(String(v)); },
    get location() { return g.location; }, set location(v) { __aib_navigate(String(v)); }, get URL() { return g.location.href; },
    get documentURI() { return g.location.href; }, get domain() { return g.location.hostname; }, set domain(v) {},
    referrer: '', compatMode: 'CSS1Compat', characterSet: 'UTF-8',
    visibilityState: 'visible', hidden: false, styleSheets: [],
    fonts: (() => {
      const _set = new Set();
      return {
        get size() { return _set.size; },
        add(ff) { if (ff) _set.add(ff); return this; },
        delete(ff) { return _set.delete(ff); },
        has(ff) { return _set.has(ff); },
        clear() { _set.clear(); },
        forEach(cb, thisArg) { _set.forEach((v) => cb.call(thisArg, v, v, this)); },
        check(spec) {
          const s = String(spec || '').toLowerCase();
          for (const ff of _set) {
            if (ff.status === 'loaded' && s.includes(String(ff.family || '').replace(/["']/g, '').toLowerCase())) return true;
          }
          return false;
        },
        load(spec) {
          const proms = [];
          const s = String(spec || '').toLowerCase();
          for (const ff of _set) {
            if (!s || s.includes(String(ff.family || '').replace(/["']/g, '').toLowerCase())) proms.push(ff.load());
          }
          return Promise.all(proms);
        },
        get ready() { return Promise.all(Array.from(_set, ff => ff.load ? ff.load() : Promise.resolve(ff))).then(() => this); },
        [Symbol.iterator]() { return _set.values(); },
      };
    })(),
    get forms() { return this.getElementsByTagName('form'); },
    get links() { return _els(__aib_query_selector_all(0, 'a[href]')); },
    get images() { return this.getElementsByTagName('img'); },
    get scripts() { return this.getElementsByTagName('script'); },
    getElementById(id) { if (_separate(this)) return this.getElementById(id); return _wrap(__aib_get_element_by_id(0, String(id))); },
    elementFromPoint(x, y) { return _wrap(__aib_element_from_point(Number(x) || 0, Number(y) || 0)); },
    elementsFromPoint(x, y) { const e = this.elementFromPoint(x, y); return e ? [e] : []; },
    querySelector(sel) { if (_separate(this)) return this.querySelector(sel); return _wrap(__aib_query_selector(0, String(sel))); },
    querySelectorAll(sel) { if (_separate(this)) return this.querySelectorAll(sel); return _nodes(__aib_query_selector_all(0, String(sel))); },
    getElementsByTagName(t) { if (_separate(this)) return this.getElementsByTagName(t); return _els(__aib_get_by_tag(0, String(t))); },
    getElementsByTagNameNS(_, t) { return this.getElementsByTagName(t); },
    getElementsByName(n) { return this.querySelectorAll('[name="' + String(n).replace(/["\\]/g, '\\$&') + '"]'); },
    getElementsByClassName(c) { if (_separate(this)) return this.getElementsByClassName(c); return _els(__aib_get_by_class(0, String(c))); },
    createElement(tag) {
      const id = __aib_create_element(String(tag));
      if (/^(script|link)$/i.test(tag)) _added.add(id);
      const el = _wrap(id);
      if (_rt.upgradeElement) _rt.upgradeElement(id);
      return _nodeCache.get(id) || el;
    },
    createElementNS(ns, tag) { const el = this.createElement(tag); if (ns && ns !== _NS.html) el.__ns = String(ns); return el; },
    createTextNode(txt) { return _wrap(__aib_create_text(String(txt))); },
    createComment(txt) { return _wrap(__aib_create_comment(String(txt))); },
    createDocumentFragment() { return _wrap(__aib_create_fragment()); },
    createEvent(kind) { return new ({ CustomEvent, MouseEvent, MouseEvents: MouseEvent, KeyboardEvent }[kind] || Event)(''); },
    createTreeWalker(root, show, filter) { __aib_load_ext(6); return new g.TreeWalker(root, show, filter); },
    createNodeIterator(root, show, filter) { __aib_load_ext(6); return new g.NodeIterator(root, show, filter); },
    importNode(node, deep) { return node ? node.cloneNode(!!deep) : null; },
    adoptNode(node) { return node; },
    execCommand(cmd, showUI, val) {
      const c = String(cmd || '').toLowerCase();
      const el = g.document.activeElement;
      if (!['inserttext','delete','selectall','copy','cut','paste','bold','italic'].includes(c)) return false;
      if (!el) return c === 'copy' || c === 'paste';
      const isInp = el.tagName === 'INPUT' || el.tagName === 'TEXTAREA';
      const isEd = el.getAttribute && el.getAttribute('contenteditable') != null && el.getAttribute('contenteditable') !== 'false';
      if (c === 'copy') { __aib_clipboard_set(isInp ? String(el.value || '') : String(el.textContent || '')); return true; }
      if (c === 'selectall') return true;
      if (c === 'cut') {
        __aib_clipboard_set(isInp ? String(el.value || '') : String(el.textContent || ''));
        if (isInp) el.value = ''; else if (isEd) el.textContent = '';
      } else if (c === 'paste') {
        const pv = __aib_clipboard_get();
        if (isInp) el.value = String(el.value || '') + pv; else if (isEd) el.textContent = String(el.textContent || '') + pv;
      } else if (c === 'inserttext') {
        const tv = String(val == null ? '' : val);
        if (isInp) el.value = String(el.value || '') + tv; else if (isEd) el.textContent = String(el.textContent || '') + tv;
        else return false;
      } else if (c === 'delete') {
        if (isInp) el.value = String(el.value || '').slice(0, -1); else if (isEd) el.textContent = String(el.textContent || '').slice(0, -1);
      } else if (c === 'bold' || c === 'italic') {
        if (isEd && el.style) { if (c === 'bold') el.style.fontWeight = 'bold'; else el.style.fontStyle = 'italic'; }
      }
      el.dispatchEvent(new Event('beforeinput', { bubbles: true, cancelable: true }));
      el.dispatchEvent(new Event('input', { bubbles: true }));
      return true;
    },
    queryCommandSupported(cmd) {
      return ['inserttext','delete','selectall','copy','cut','paste','bold','italic'].includes(String(cmd || '').toLowerCase());
    },
    queryCommandEnabled(cmd) { return this.queryCommandSupported(cmd); },
    getAnimations() { return (g.__aib_anims || []).slice(); },
    contains(n) { return n === g.document || !!(g.document.documentElement && g.document.documentElement.contains(n)); },
    currentScript: null,
    write(...parts) {
      if (g.document.currentScript) { if (!_rt.noWrite) _rt.written = (_rt.written || '') + parts.join(''); }
      else if (_rt.opened != null) _rt.opened += parts.join('');
    },
    writeln(...parts) { this.write(...parts, '\n'); },
    addEventListener(type, fn, opts) {
      if (!_isL(fn)) return;
      const m = _getListenerMap(0);
      let arr = m.get(type); if (!arr) { arr = []; m.set(type, arr); }
      _addL(this, arr, type, fn, opts);
    },
    removeEventListener(type, fn) {
      const m = _listeners.get(0); if (!m) return;
      const arr = m.get(type); if (!arr) return;
      m.set(type, arr.filter(x => x.fn !== fn));
    },
    dispatchEvent(ev) { return _fireRoot(ev); },
    get activeElement() { return _focused && _focused.isConnected ? _focused : this.body; }
  };
  Object.setPrototypeOf(g.document, HTMLDocument.prototype);
  // Zone.js (Angular) replaces these on EventTarget.prototype and must see nodes, document and window too.
  for (const m of ['addEventListener', 'removeEventListener', 'dispatchEvent']) {
    const plain = EventTarget.prototype[m], node = Node.prototype[m], root = g.document[m];
    delete Node.prototype[m];
    EventTarget.prototype[m] = function(...a) { return (this === g.document ? root : this.__et ? plain : node).apply(this, a); };
    g[m] = g.document[m] = (...a) => EventTarget.prototype[m].apply(g.document, a);
  }
  Object.defineProperty(g.document, Symbol.toStringTag, { value: 'HTMLDocument' });

  const _loc = {
    get href() { return __aib_get_location().href; }, set href(v) { _go(String(v)); },
    get origin() { return __aib_get_location().origin; }, get protocol() { return __aib_get_location().protocol; },
    get host() { return __aib_get_location().host; }, get hostname() { return __aib_get_location().hostname; },
    get pathname() { return __aib_get_location().pathname; }, get search() { return __aib_get_location().search; },
    get hash() { return __aib_get_location().hash; },
    get port() { return (this.host.match(/:(\d+)$/) || [])[1] || ''; },
    set hash(v) {
      const h = String(v).replace(/^#?/, '#');
      if (h === (this.hash || '#')) return;
      const from = this.href;
      g.history.pushState(null, '', from.split('#')[0] + h);
      _moved(from);
    },
    set search(v) { this.href = this.pathname + String(v).replace(/^\??/, '?'); }, set pathname(v) { this.href = String(v) + this.search; },
    assign(v) { _go(String(v)); }, replace(v) { _go(String(v)); },
    reload() { __aib_navigate(__aib_get_location().href); }, toString() { return this.href; }
  };
  // `location = url` navigates.
  Object.defineProperty(g, 'location', { configurable: true, enumerable: true, get() { return _loc; }, set(v) { _go(String(v)); } });
  // Entries this page made itself. Going past them would leave the page, which only the agent does.
  const _entries = [{ state: null, url: '' }];
  let _entry = 0;
  const _moved = (from) => _macrotasks.push(() => {
    const now = _loc.href;
    _fireRoot(Object.assign(new Event('popstate'), { state: g.history.state }));
    if (from.split('#')[1] !== now.split('#')[1]) _fireRoot(Object.assign(new Event('hashchange'), { oldURL: from, newURL: now }));
  });
  // A link to a place in this page moves there without loading it again.
  const _go = (url) => {
    const r = __aib_resolve_url(url, undefined), here = _loc.href.split('#')[0];
    if (r && r.href.includes('#') && r.href.split('#')[0] === here) _loc.hash = r.href.slice(here.length);
    else __aib_navigate(url);
  };
  const _setUrl = (url) => {
    if (url != null && !__aib_replace_url_state(String(url))) throw new g.DOMException('A history entry must stay on ' + _loc.origin, 'SecurityError');
  };
  g.history = {
    scrollRestoration: 'auto',
    get length() { return _entries.length; }, get state() { return _entries[_entry].state; },
    pushState(state, _, url) {
      _entries[_entry].url = _loc.href;
      _setUrl(url);
      _entries.splice(++_entry, Infinity, { state, url: _loc.href });
    },
    replaceState(state, _, url) { _setUrl(url); _entries[_entry] = { state, url: _loc.href }; },
    back() { this.go(-1); }, forward() { this.go(1); },
    go(n = 0) {
      _macrotasks.push(() => {
        if (!n || !_entries[_entry + n]) return;
        const from = _loc.href;
        _entries[_entry].url = from;
        _entry += n;
        __aib_replace_url_state(_entries[_entry].url);
        _moved(from);
      });
    }
  };
  const _makeStorage = (isSession) => new Proxy({
    get length() { return __aib_storage_keys(isSession).length; },
    key(i) { return __aib_storage_keys(isSession)[i] ?? null; },
    getItem(k) { return __aib_storage_get(isSession, String(k)); },
    setItem(k, v) { __aib_storage_set(isSession, String(k), String(v)); },
    removeItem(k) { __aib_storage_remove(isSession, String(k)); },
    clear() { __aib_storage_clear(isSession); }
  }, {
    get(t, k) { return k in t || typeof k !== 'string' ? t[k] : t.getItem(k) ?? undefined; },
    set(t, k, v) { t.setItem(k, v); return true; },
    has(t, k) { return k in t || (typeof k === 'string' && t.getItem(k) !== null); },
    deleteProperty(t, k) { t.removeItem(k); return true; },
    ownKeys() { return __aib_storage_keys(isSession); },
    getOwnPropertyDescriptor(t, k) {
      const value = typeof k === 'string' ? t.getItem(k) : null;
      return value === null ? undefined : { value, writable: true, enumerable: true, configurable: true };
    }
  });
  g.localStorage = _makeStorage(false);
  g.sessionStorage = _makeStorage(true);

  g.setTimeout = (fn, delay = 0, ...args) => {
    const id = _nextTimerId++;
    const cb = typeof fn === 'function' ? () => fn(...args) : () => eval(String(fn));
    const d = Math.max(0, Number(delay) || 0);
    _timers.push({ id, fn: cb, delay: d, due: Date.now() + d, interval: false, cancelled: false });
    return id;
  };
  g.clearTimeout = (id) => { for (const t of _timers) if (t.id === id) t.cancelled = true; };
  g.setInterval = (fn, delay = 0, ...args) => {
    const id = _nextTimerId++;
    const d = Math.max(16, Number(delay) || 16);
    const cb = typeof fn === 'function' ? () => fn(...args) : () => eval(String(fn));
    _timers.push({ id, fn: cb, delay: d, due: Date.now() + d, interval: true, cancelled: false });
    return id;
  };
  g.clearInterval = g.clearTimeout;
  g.queueMicrotask = (fn) => Promise.resolve().then(fn);
  g.requestAnimationFrame = (fn) => {
    const id = _nextTimerId++;
    _timers.push({ id, fn: () => fn(_frameTime = Math.max(__aib_now_ms(), _frameTime)), delay: 16, due: Date.now() + 16, interval: false, raf: true, cancelled: false });
    return id;
  };
  g.cancelAnimationFrame = g.clearTimeout;
  g.requestIdleCallback = (fn) => g.setTimeout(() => fn({ didTimeout: false, timeRemaining: () => 50 }), 1);
  g.cancelIdleCallback = g.clearTimeout;

  g.crypto = {
    getRandomValues(arr) { const bs = __aib_random_bytes(arr.length); for (let i = 0; i < arr.length; i++) arr[i] = bs[i]; return arr; },
    randomUUID() {
      const bs = __aib_random_bytes(16);
      bs[6] = (bs[6] & 0x0f) | 0x40; bs[8] = (bs[8] & 0x3f) | 0x80;
      const h = bs.map(b => b.toString(16).padStart(2, '0')).join('');
      return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;
    },
    subtle: {
      digest(algo, data) {
        const name = typeof algo === 'string' ? algo : (algo && algo.name) || '';
        const buf = data instanceof ArrayBuffer ? data : (data && data.buffer ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) : new Uint8Array(data).buffer);
        try { return Promise.resolve(__aib_subtle_digest(name, buf)); } catch (e) { return Promise.reject(e); }
      },
      importKey(fmt, keyData, algo, extractable, usages) {
        const raw = keyData instanceof ArrayBuffer ? keyData.slice(0) : (keyData && keyData.buffer ? keyData.buffer.slice(keyData.byteOffset, keyData.byteOffset + keyData.byteLength) : new Uint8Array(keyData).buffer);
        return Promise.resolve({ type: 'secret', extractable: !!extractable, algorithm: typeof algo === 'string' ? { name: algo } : algo, usages: usages || [], _raw: raw });
      },
      exportKey(_, key) { return Promise.resolve(key._raw ? key._raw.slice(0) : new ArrayBuffer(0)); },
      sign(algo, key, data) {
        const name = typeof algo === 'string' ? algo : (algo && algo.name) || '';
        const buf = data instanceof ArrayBuffer ? data : (data && data.buffer ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) : new Uint8Array(data).buffer);
        if (name.toUpperCase() === 'HMAC') {
          const hash = (key.algorithm && key.algorithm.hash && (key.algorithm.hash.name || key.algorithm.hash)) || 'SHA-256';
          try { return Promise.resolve(__aib_subtle_hmac(hash, key._raw, buf)); } catch (e) { return Promise.reject(e); }
        }
        return Promise.reject(new DOMException('Unsupported sign algorithm', 'NotSupportedError'));
      },
      verify(algo, key, sig, data) {
        return this.sign(algo, key, data).then(mac => {
          const a = new Uint8Array(mac), b = new Uint8Array(sig instanceof ArrayBuffer ? sig : sig.buffer);
          if (a.length !== b.length) return false;
          let d = 0; for (let i = 0; i < a.length; i++) d |= (a[i] ^ b[i]);
          return d === 0;
        });
      },
      encrypt(algo, key, data) {
        const name = (typeof algo === 'string' ? algo : algo.name || '').toUpperCase();
        if (name === 'AES-GCM') {
          const iv = algo.iv instanceof ArrayBuffer ? algo.iv : algo.iv.buffer.slice(algo.iv.byteOffset, algo.iv.byteOffset + algo.iv.byteLength);
          const buf = data instanceof ArrayBuffer ? data : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
          try { return Promise.resolve(__aib_subtle_aes_gcm(true, key._raw, iv, buf, null, (algo.tagLength || 128) / 8)); } catch (e) { return Promise.reject(e); }
        }
        return Promise.reject(new DOMException('Unsupported encrypt algorithm', 'NotSupportedError'));
      },
      decrypt(algo, key, data) {
        const name = (typeof algo === 'string' ? algo : algo.name || '').toUpperCase();
        if (name === 'AES-GCM') {
          const iv = algo.iv instanceof ArrayBuffer ? algo.iv : algo.iv.buffer.slice(algo.iv.byteOffset, algo.iv.byteOffset + algo.iv.byteLength);
          const buf = data instanceof ArrayBuffer ? data : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
          try { return Promise.resolve(__aib_subtle_aes_gcm(false, key._raw, iv, buf, null, (algo.tagLength || 128) / 8)); } catch (e) { return Promise.reject(e); }
        }
        return Promise.reject(new DOMException('Unsupported decrypt algorithm', 'NotSupportedError'));
      },
      generateKey(algo, extractable, usages) {
        const len = ((algo && algo.length) || 256) / 8;
        const bs = new Uint8Array(__aib_random_bytes(len));
        return Promise.resolve({ type: 'secret', extractable: !!extractable, algorithm: algo, usages: usages || [], _raw: bs.buffer });
      }
    }
  };
  g.structuredClone = (val) => {
    const seen = new WeakMap();
    function clone(v) {
      if (v === null || typeof v !== 'object') return v;
      if (seen.has(v)) return seen.get(v);
      if (v instanceof Date) return new Date(v.getTime());
      if (v instanceof RegExp) return new RegExp(v.source, v.flags);
      if (v instanceof ArrayBuffer) return v.slice(0);
      if (ArrayBuffer.isView(v)) return new v.constructor(v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength));
      if (v instanceof Map) { const m = new Map(); seen.set(v, m); v.forEach((mv, mk) => m.set(clone(mk), clone(mv))); return m; }
      if (v instanceof Set) { const s = new Set(); seen.set(v, s); v.forEach(sv => s.add(clone(sv))); return s; }
      if (Array.isArray(v)) { const a = []; seen.set(v, a); for (let i = 0; i < v.length; i++) a[i] = clone(v[i]); return a; }
      const o = {}; seen.set(v, o);
      for (const k of Object.keys(v)) o[k] = clone(v[k]);
      return o;
    }
    return clone(val);
  };
  // String() throws on objects without a prototype; logging never does.
  const _strs = a => a.map(x => { try { return String(x); } catch (e) { return '[object Object]'; } });
  g.console = {
    log: (...a) => __aib_console_log('log', ..._strs(a)),
    info: (...a) => __aib_console_log('info', ..._strs(a)),
    warn: (...a) => __aib_console_log('warning', ..._strs(a)),
    error: (...a) => __aib_console_log('error', ..._strs(a)),
    debug: (...a) => __aib_console_log('debug', ..._strs(a)),
  };
  g.navigator = {
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) DOMScape/)JS" DOMSCAPE_VERSION R"JS(',
    language: 'en-US', languages: ['en-US', 'en'], platform: 'Linux x86_64',
    hardwareConcurrency: 4, onLine: true, vendor: '', appName: 'Netscape', appVersion: '5.0 (X11; Linux x86_64)', product: 'Gecko',
    cookieEnabled: true, maxTouchPoints: 0, plugins: [], mimeTypes: [], javaEnabled: () => false,
    sendBeacon: () => true,  // beacons only carry analytics: accepted, never sent
    permissions: { query: (d) => Promise.resolve({ name: d && d.name, state: 'denied', onchange: null, addEventListener() {}, removeEventListener() {} }) },
    geolocation: { getCurrentPosition(ok, err) { if (err) g.queueMicrotask(() => err({ code: 1, message: 'denied' })); }, watchPosition(ok, err) { this.getCurrentPosition(ok, err); return 0; }, clearWatch() {} },
    serviceWorker: (() => {
      let _readyResolve = null;
      const _ready = new Promise(r => { _readyResolve = r; });
      const _swListeners = new Map();
      const _mkReg = (info) => {
        const active = {
          scriptURL: info.scriptURL,
          state: info.state || 'activated',
          postMessage(msg) {
            const raw = __aib_sw_post_message(info.scope, JSON.stringify(msg === undefined ? null : msg));
            try {
              const replies = JSON.parse(raw || '[]');
              for (const rep of replies) {
                g.queueMicrotask(() => {
                  const ev = new Event('message'); ev.data = rep; ev.source = active;
                  if (typeof sw.onmessage === 'function') sw.onmessage(ev);
                  sw.dispatchEvent(ev);
                });
              }
            } catch (_) {}
          }
        };
        const reg = {
          active, installing: null, waiting: null, scope: info.scope,
          update() { return Promise.resolve(reg); },
          unregister() { return Promise.resolve(__aib_sw_unregister(info.scope)); },
          addEventListener() {}, removeEventListener() {}
        };
        return reg;
      };
      const sw = {
        onmessage: null,
        get controller() {
          const info = __aib_sw_get_reg(g.location.href);
          return info ? _mkReg(info).active : null;
        },
        register(scriptUrl, opts) {
          const scope = (opts && opts.scope) ? String(opts.scope) : '';
          const res = __aib_sw_register(String(scriptUrl || ''), scope);
          if (!res || !res.ok) return Promise.reject(new TypeError((res && res.error) || 'ServiceWorker registration failed'));
          const reg = _mkReg(res);
          if (_readyResolve) { _readyResolve(reg); _readyResolve = null; }
          return Promise.resolve(reg);
        },
        getRegistration(u) {
          const info = __aib_sw_get_reg(u ? String(u) : g.location.href);
          return Promise.resolve(info ? _mkReg(info) : undefined);
        },
        getRegistrations() {
          return Promise.resolve((__aib_sw_list() || []).map(_mkReg));
        },
        ready: _ready,
        addEventListener(t, fn) { if (!_swListeners.has(t)) _swListeners.set(t, []); _swListeners.get(t).push(fn); },
        removeEventListener(t, fn) { const a = _swListeners.get(t); if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } },
        dispatchEvent(ev) { const a = _swListeners.get(ev.type) || []; for (const fn of a) fn(ev); return true; },
      };
      return sw;
    })(),
    mediaDevices: {
      enumerateDevices: () => Promise.resolve([
        { deviceId: 'domscape-audio-0', kind: 'audioinput', label: 'DOMScape Synthetic Microphone', groupId: 'domscape' },
        { deviceId: 'domscape-video-0', kind: 'videoinput', label: 'DOMScape Synthetic Camera', groupId: 'domscape' },
      ]),
      getUserMedia(constraints) {
        __aib_load_ext(5);
        const tracks = [];
        if (constraints && constraints.audio) tracks.push(new g.MediaStreamTrack('audio', 'DOMScape Audio'));
        if (constraints && constraints.video) tracks.push(new g.MediaStreamTrack('video', 'DOMScape Video'));
        return Promise.resolve(new g.MediaStream(tracks));
      }
    },
    clipboard: {
      writeText(txt) { __aib_clipboard_set(String(txt == null ? '' : txt)); return Promise.resolve(); },
      readText() { return Promise.resolve(__aib_clipboard_get()); },
    },
    locks: {
      request(name, optsOrCb, maybeCb) {
        const cb = typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
        const mode = (optsOrCb && typeof optsOrCb === 'object' && optsOrCb.mode) || 'exclusive';
        if (typeof cb !== 'function') return Promise.resolve(undefined);
        try { return Promise.resolve(cb({ name: String(name || ''), mode })); } catch (e) { return Promise.reject(e); }
      },
      query: () => Promise.resolve({ held: [], pending: [] }),
    },
    storage: (() => {
      const _opfsFiles = new Map();
      let _opfsBytes = 0;
      const _mkFileHandle = (path, name) => ({
        kind: 'file', name,
        getFile() {
          const data = _opfsFiles.get(path) || '';
          return Promise.resolve({ name, size: data.length, text: () => Promise.resolve(data), arrayBuffer: () => { const u = new Uint8Array(data.length); for (let i = 0; i < data.length; i++) u[i] = data.charCodeAt(i) & 0xFF; return Promise.resolve(u.buffer); } });
        },
        createWritable() {
          let buf = '';
          return Promise.resolve({
            write(chunk) {
              const s = typeof chunk === 'string' ? chunk : (chunk && chunk.buffer ? String.fromCharCode(...new Uint8Array(chunk.buffer, chunk.byteOffset || 0, chunk.byteLength || 0)) : String(chunk || ''));
              buf += s;
              return Promise.resolve();
            },
            close() {
              const prev = (_opfsFiles.get(path) || '').length;
              if (_opfsBytes - prev + buf.length > 4 * 1024 * 1024) return Promise.reject(new DOMException('OPFS quota exceeded (4 MB)', 'QuotaExceededError'));
              _opfsBytes = _opfsBytes - prev + buf.length;
              _opfsFiles.set(path, buf);
              return Promise.resolve();
            }
          });
        }
      });
      const _mkDir = (prefix, name) => ({
        kind: 'directory', name,
        getFileHandle(fn, opts) {
          const p = prefix + fn;
          if (!_opfsFiles.has(p)) {
            if (opts && opts.create) _opfsFiles.set(p, '');
            else return Promise.reject(new DOMException('File not found', 'NotFoundError'));
          }
          return Promise.resolve(_mkFileHandle(p, String(fn)));
        },
        getDirectoryHandle(dn) { return Promise.resolve(_mkDir(prefix + dn + '/', String(dn))); },
        removeEntry(en) {
          const p = prefix + en;
          if (_opfsFiles.has(p)) { _opfsBytes -= _opfsFiles.get(p).length; _opfsFiles.delete(p); }
          return Promise.resolve();
        },
        async *entries() {
          for (const k of _opfsFiles.keys()) {
            if (k.startsWith(prefix)) { const rest = k.slice(prefix.length); if (!rest.includes('/')) yield [rest, _mkFileHandle(k, rest)]; }
          }
        }
      });
      return {
        estimate: () => Promise.resolve({ quota: 4 * 1024 * 1024, usage: _opfsBytes }),
        persisted: () => Promise.resolve(false),
        persist: () => Promise.resolve(false),
        getDirectory: () => Promise.resolve(_mkDir('/', '')),
      };
    })(),
    requestMediaKeySystemAccess(keySystem) {
      return Promise.reject(new DOMException("DRM keySystem '" + String(keySystem || '') + "' is not decrypted in DOMScape native engine", 'NotSupportedError'));
    },
  };
  class CSSStyleSheet {
    constructor() { this._rules = []; this.cssRules = []; }
    replaceSync(text) {
      const s = String(text || '');
      this._rules = s.split('}').map(r => r.trim()).filter(Boolean).map(r => r + '}');
      this.cssRules = this._rules.map(r => ({ cssText: r }));
      __aib_add_stylesheet(s);
    }
    replace(text) { this.replaceSync(text); return Promise.resolve(this); }
    insertRule(rule, idx) {
      const i = idx == null ? this._rules.length : Math.max(0, Math.min(this._rules.length, idx | 0));
      const r = String(rule || '');
      this._rules.splice(i, 0, r);
      this.cssRules = this._rules.map(x => ({ cssText: x }));
      __aib_add_stylesheet(r);
      return i;
    }
    deleteRule(idx) {
      this._rules.splice(idx | 0, 1);
      this.cssRules = this._rules.map(x => ({ cssText: x }));
    }
  }
  g.CSSStyleSheet = CSSStyleSheet;
  g.CSS = {
    supports(prop, val) {
      const s = (val === undefined ? String(prop || '') : (String(prop || '') + ':' + String(val || ''))).toLowerCase();
      return /display|visibility|opacity|position|z-index|color|background|border|width|height|margin|padding|flex|grid|font|text-decoration|box-shadow|transform|overflow/.test(s);
    },
    escape: (s) => String(s).replace(/[\x01-\x1f\x7f]|^-?\d|^-$|[^\w\-\u0080-\uffff]/g, (c) =>
      /[\x01-\x1f\x7f\d]$/.test(c) ? c.slice(0, -1) + '\\' + c.charCodeAt(c.length - 1).toString(16) + ' ' : '\\' + c),
  };
  let _docSheets = [];
  Object.defineProperty(g.document, 'adoptedStyleSheets', {
    get() { return _docSheets; },
    set(arr) {
      _docSheets = Array.isArray(arr) ? arr.slice() : [];
      for (const sh of _docSheets) {
        if (sh && Array.isArray(sh._rules) && sh._rules.length > 0) __aib_add_stylesheet(sh._rules.join('\n'));
      }
    }
  });
  if (g.performance) {
    const _nav = { name: g.location.href, entryType: 'navigation', type: 'navigate', startTime: 0, duration: 0, redirectCount: 0, transferSize: 0, encodedBodySize: 0, decodedBodySize: 0, nextHopProtocol: 'h2', activationStart: 0 };
    const _t0 = Math.round(g.performance.timeOrigin || Date.now()), _timing = {};
    for (const k of 'navigationStart fetchStart domainLookupStart domainLookupEnd connectStart connectEnd secureConnectionStart requestStart responseStart responseEnd domLoading domInteractive domContentLoadedEventStart domContentLoadedEventEnd domComplete loadEventStart loadEventEnd'.split(' ')) { _timing[k] = _t0; _nav[k] = 0; }
    _nav.toJSON = () => ({ ..._nav });
    g.performance.timing = _timing;
    g.performance.navigation = { type: 0, redirectCount: 0 };
    g.performance.setResourceTimingBufferSize = g.performance.clearResourceTimings = () => {};
    g.performance.toJSON = () => ({ timeOrigin: _t0 });
    g.__aib_perf_entries = [_nav];
    g.__aib_perf_obs = [];
    const _emitPerf = (entry) => {
      g.__aib_perf_entries.push(entry);
      if (g.__aib_perf_entries.length > 256) g.__aib_perf_entries.shift();
      for (const o of g.__aib_perf_obs) {
        if (!o._types || o._types.includes(entry.entryType)) {
          g.queueMicrotask(() => { try { o._cb({ getEntries: () => [entry] }, o); } catch {} });
        }
      }
    };
    g.performance.mark = (name) => { const e = { name: String(name || ''), entryType: 'mark', startTime: g.performance.now(), duration: 0 }; _emitPerf(e); return e; };
    g.performance.measure = (name, startMark, endMark) => {
      const findT = (m) => { if (!m) return 0; const f = g.__aib_perf_entries.filter(x => x.name === m); return f.length ? f[f.length - 1].startTime : 0; };
      const st = findT(startMark), en = endMark ? findT(endMark) : g.performance.now();
      const e = { name: String(name || ''), entryType: 'measure', startTime: st, duration: Math.max(0, en - st) };
      _emitPerf(e); return e;
    };
    g.performance.getEntries = () => g.__aib_perf_entries.slice();
    g.performance.getEntriesByType = (t) => g.__aib_perf_entries.filter(x => x.entryType === t);
    g.performance.getEntriesByName = (n) => g.__aib_perf_entries.filter(x => x.name === n);
    g.performance.clearMarks = (n) => { g.__aib_perf_entries = g.__aib_perf_entries.filter(x => x.entryType !== 'mark' || (n && x.name !== n)); };
    g.performance.clearMeasures = (n) => { g.__aib_perf_entries = g.__aib_perf_entries.filter(x => x.entryType !== 'measure' || (n && x.name !== n)); };
  }
  g.getComputedStyle = (el) => {
    const cs = (el && el.__id) ? __aib_computed_style(el.__id) : { display: 'block', visibility: 'visible', opacity: 1, pointerEvents: 'auto', position: 'static', zIndex: 'auto' };
    // Layout is costly, so it is done only when a size is read.
    const px = (k) => (el && el.__id) ? __aib_layout_rect(el.__id)[k] + 'px' : '0px';
    const base = { ...cs, opacity: String(cs.opacity), get width() { return px('width'); }, get height() { return px('height'); }, fontSize: '16px' };
    const toCamel = (k) => String(k).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    base.getPropertyValue = (k) => { const v = base[k] !== undefined ? base[k] : base[toCamel(k)]; return v === undefined ? '' : String(v); };
    return new Proxy(base, {
      get(t, p) { if (p in t) return t[p]; if (typeof p === 'string') { const v = t[toCamel(p)]; return v === undefined ? '' : String(v); } return undefined; }
    });
  };
  g.alert = (m) => __aib_dialog('alert', String(m ?? ''));
  g.confirm = (m) => __aib_dialog('confirm', String(m ?? ''));
  g.prompt = (m, def = '') => __aib_dialog('prompt', String(m ?? '')) ? String(def) : null;
  g.open = (url) => __aib_open_popup(String(url || ''));
  const mediaLength = (v) => parseFloat(v) * (/em$/.test(v) ? 16 : 1);
  const mediaCompare = (a, op, b) => op === '<' ? a < b : op === '<=' ? a <= b : op === '>' ? a > b : op === '>=' ? a >= b : a === b;
  const mediaFeature = (f) => {
    const size = (name) => name === 'width' ? g.innerWidth : g.innerHeight;
    let m = f.match(/^(min-|max-)?(width|height)\s*:\s*([0-9.]+(?:px|r?em)?)$/);
    if (m) return mediaCompare(size(m[2]), m[1] === 'min-' ? '>=' : m[1] ? '<=' : '=', mediaLength(m[3]));
    m = f.match(/^(?:([0-9.]+(?:px|r?em)?)\s*([<>]=?|=)\s*)?(width|height)\s*(?:([<>]=?|=)\s*([0-9.]+(?:px|r?em)?))?$/);
    if (m) return (!m[2] || mediaCompare(mediaLength(m[1]), m[2], size(m[3]))) && (!m[4] || mediaCompare(size(m[3]), m[4], mediaLength(m[5])));
    m = f.match(/^orientation\s*:\s*(\w+)$/);
    if (m) return m[1] === (g.innerWidth > g.innerHeight ? 'landscape' : 'portrait');
    return /^(prefers-reduced-motion(\s*:\s*reduce)?|prefers-color-scheme\s*:\s*light|(any-)?hover(\s*:\s*hover)?|(any-)?pointer(\s*:\s*fine)?)$/.test(f);
  };
  const mediaQuery = (text) => {
    const [, not, type, rest] = text.trim().match(/^(not\b)?\s*(?:only\b)?\s*([a-z]*)(.*)$/s);
    const features = [...rest.matchAll(/(not\s*)?\(([^()]+)\)/g)].map((m) => mediaFeature(m[2].trim()) !== !!m[1]);
    const matches = (!type || type === 'all' || type === 'screen') &&
      (/\)\s*or\s*\(/.test(rest) ? features.some(Boolean) : features.every(Boolean));
    return matches !== !!not;
  };
  g.matchMedia = (q) => {
    const media = String(q || '');
    const matches = media.toLowerCase().split(',').some(mediaQuery);
    return { matches, media, onchange: null, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent: () => true };
  };
  let scrollQueued = false;
  g.scrollTo = (x, y) => {
    if (x && typeof x === 'object') { y = x.top ?? g.scrollY; x = x.left ?? g.scrollX; }
    x = Math.max(0, Number(x) || 0); y = Math.max(0, Number(y) || 0);
    if (x === g.scrollX && y === g.scrollY) return;
    // First note what the page's own changes moved out of view, so that it counts as new when it comes back.
    if (_rt.intersect) _rt.intersect();
    g.scrollX = g.pageXOffset = x; g.scrollY = g.pageYOffset = y;
    __aib_set_scroll(x, y);
    if (_rt.intersect) _rt.intersect();
    if (scrollQueued) return;
    scrollQueued = true;
    _macrotasks.push(() => { scrollQueued = false; g.document.dispatchEvent(new Event('scroll', { bubbles: true })); });
  };
  g.scrollBy = (dx, dy) => {
    if (dx && typeof dx === 'object') { dy = dx.top; dx = dx.left; }
    g.scrollTo(g.scrollX + (Number(dx) || 0), g.scrollY + (Number(dy) || 0));
  };
  // Scrolls for the agent, a screen at a time. Gives [scrollY, page height].
  g.__aib_scroll = (direction) => {
    const end = () => Math.max(0, __aib_page_height() - g.innerHeight);
    const to = direction === 'top' ? 0 : /up$/.test(direction) ? g.scrollY - g.innerHeight : Math.min(end(), g.scrollY + g.innerHeight);
    g.scrollTo(g.scrollX, to);
    return JSON.stringify([Math.round(g.scrollY), Math.round(__aib_page_height())]);
  };
  g.innerWidth = __aib_viewport(false); g.innerHeight = __aib_viewport(true);
  g.__aib_resized = () => {
    const w = __aib_viewport(false), h = __aib_viewport(true);
    if (w === g.innerWidth && h === g.innerHeight) return;
    g.innerWidth = w; g.innerHeight = h;
    g.dispatchEvent(new Event('resize'));
    if (_rt.intersect) _rt.intersect();
  };
  g.scrollX = 0; g.scrollY = 0; g.pageXOffset = 0; g.pageYOffset = 0;
  g.devicePixelRatio = 1;
  g.screen = { width: 1280, height: 900, availWidth: 1280, availHeight: 900, colorDepth: 24, pixelDepth: 24 };
  g.visualViewport = { width: 1280, height: 900, scale: 1, offsetLeft: 0, offsetTop: 0, addEventListener() {}, removeEventListener() {} };
  g.postMessage = (data) => {
    _macrotasks.push(() => { const ev = new Event('message'); ev.data = data; ev.origin = g.location.origin; ev.source = g; g.dispatchEvent(ev); });
  };

  Object.assign(g, {
    Event, CustomEvent, MouseEvent, KeyboardEvent, InputEvent, SubmitEvent, FocusEvent, PointerEvent, WheelEvent, CompositionEvent, EventTarget,
    Node, Text, Comment, DocumentFragment, ShadowRoot, Element,
    HTMLElement: CustomHTMLElement,
    HTMLTableElement, HTMLTableSectionElement, HTMLTableRowElement, HTMLTableCellElement,
    HTMLInputElement, HTMLButtonElement, HTMLSelectElement, HTMLOptionElement, HTMLTextAreaElement,
    HTMLAnchorElement, HTMLFormElement, HTMLTemplateElement, HTMLCanvasElement, HTMLIFrameElement, HTMLImageElement,
    HTMLMediaElement, HTMLAudioElement, HTMLVideoElement, VTTCue,
    NodeList, HTMLCollection, NamedNodeMap, Attr, CharacterData, Document, HTMLDocument,
    HTMLScriptElement, HTMLLinkElement, HTMLStyleElement, HTMLMetaElement, HTMLDialogElement, HTMLSlotElement, HTMLLabelElement,
    window: g, self: g, top: g, parent: g, frames: g, opener: null, frameElement: null, name: '', closed: false, length: 0,
    outerWidth: 1280, outerHeight: 900, screenX: 0, screenY: 0, screenLeft: 0, screenTop: 0, crossOriginIsolated: false,
    isSecureContext: g.location.protocol === 'https:', origin: g.location.origin,
    focus() {}, blur() {}, stop() {}, print() {}, close() {}, scroll: g.scrollTo,
    reportError: (e) => console.error(String(e)),
  });

  // Register lazy Web API groups (loaded & compiled into runtime only when actually accessed!)
  _defLazy(['Headers', 'Request', 'Response', 'AbortSignal', 'AbortController', 'FormData', 'XMLHttpRequest'], 1);
  _defLazy(['URL', 'URLSearchParams', 'TextEncoder', 'TextDecoder', 'DOMParser'], 2);
  _defLazy(['MutationObserver', 'ResizeObserver', 'IntersectionObserver', 'MessagePort', 'MessageChannel', 'customElements'], 3);
  _defLazy(['Blob', 'File', 'BroadcastChannel', 'WebSocket', 'EventSource', 'Worker', 'Image', 'FontFace', 'FileReader'], 4);
  _defLazy(['WebAssembly', 'indexedDB', 'IDBKeyRange', 'ReadableStream', 'WritableStream', 'TransformStream', 'TextDecoderStream', 'TextEncoderStream', 'CompressionStream', 'DecompressionStream', 'caches', 'PerformanceObserver', 'ImageData', 'Path2D', 'OffscreenCanvas', 'AudioContext', 'webkitAudioContext', 'OfflineAudioContext', 'AudioBuffer', 'OscillatorNode', 'GainNode', 'AnalyserNode', 'BiquadFilterNode', 'RTCPeerConnection', 'RTCSessionDescription', 'RTCIceCandidate', 'RTCDataChannel', 'MediaStream', 'MediaStreamTrack', 'Selection', 'Range', 'ClipboardEvent', 'DataTransfer', 'DragEvent', 'TouchEvent', 'DOMMatrix', 'DOMRect', 'URLPattern'], 5);
  _defLazy('HTMLUListElement HTMLOListElement HTMLLIElement HTMLDListElement HTMLPictureElement HTMLSourceElement HTMLTrackElement HTMLBRElement HTMLHRElement HTMLTitleElement HTMLBaseElement HTMLFieldSetElement HTMLLegendElement HTMLOptGroupElement HTMLDataListElement HTMLOutputElement HTMLProgressElement HTMLMeterElement HTMLDetailsElement HTMLObjectElement HTMLEmbedElement HTMLMapElement HTMLAreaElement HTMLPreElement HTMLQuoteElement HTMLTimeElement HTMLMenuElement HTMLTableCaptionElement HTMLTableColElement HTMLHeadingElement HTMLUnknownElement UIEvent PopStateEvent HashChangeEvent MessageEvent ErrorEvent ProgressEvent PromiseRejectionEvent StorageEvent TransitionEvent AnimationEvent CloseEvent BeforeUnloadEvent PageTransitionEvent MediaQueryListEvent ToggleEvent MediaError FileList XMLHttpRequestUpload MutationRecord IntersectionObserverEntry ResizeObserverEntry PerformanceEntry PerformanceNavigationTiming PerformanceResourceTiming PerformanceMark PerformanceMeasure Crypto CryptoKey SubtleCrypto CSSStyleDeclaration CSSRule CSSStyleRule StyleSheet StyleSheetList DOMTokenList DOMStringMap DOMImplementation CustomElementRegistry MediaQueryList Touch ProcessingInstruction DocumentType CDATASection Animation TreeWalker NodeIterator XMLSerializer Option Audio Window Location History Navigator Screen Storage Performance SVGElement SVGGraphicsElement SVGSVGElement MathMLElement'.split(' '), 6);
  _defLazy(['Intl'], 7);
  // QuickJS ignores the locale and options of these.
  const _locale = (proto, name, kind, extra) => Object.defineProperty(proto, name, {
    value: function (loc, opts) {
      if (kind === 'DateTimeFormat' && Number.isNaN(this.getTime())) return 'Invalid Date';
      return new g.Intl[kind](loc, { ...opts, ...extra }).format(this.valueOf());
    }, writable: true, configurable: true,
  });
  _locale(Number.prototype, 'toLocaleString', 'NumberFormat');
  _locale(Date.prototype, 'toLocaleString', 'DateTimeFormat', { _default: 'both' });
  _locale(Date.prototype, 'toLocaleDateString', 'DateTimeFormat', { _default: 'date', _need: 'date' });
  _locale(Date.prototype, 'toLocaleTimeString', 'DateTimeFormat', { _default: 'time', _need: 'time' });
  // Scripts can nest: running one may insert and run another.
  const _outer = [];
  _rt.beginScript = (id, noWrite = false) => {
    _outer.push([g.document.currentScript, _rt.written, _rt.noWrite]);
    g.document.currentScript = _wrap(id); _rt.written = ''; _rt.noWrite = noWrite;
  };
  _rt.endScript = (loaded) => {
    const s = g.document.currentScript; const html = _rt.written;
    [g.document.currentScript, _rt.written, _rt.noWrite] = _outer.pop() || [null, '', false];
    if (s && html && s.parentNode) s.before(_markScripts(_wrap(__aib_parse_fragment(html))));
    if (s && loaded) s.dispatchEvent(new Event('load'));
  };
  // Elements without their own wrapper class: enough for `instanceof` and prototype lookups.
  const _tagClass = (tag) => { const c = class extends HTMLElement {}; Object.defineProperty(c, Symbol.hasInstance, { value: (o) => !!o && o.tagName === tag }); return c; };
  for (const [n, t] of Object.entries({ Div: 'DIV', Body: 'BODY', Html: 'HTML', Head: 'HEAD', Span: 'SPAN', Paragraph: 'P' })) g['HTML' + n + 'Element'] = _tagClass(t);
  g.NodeFilter = { FILTER_ACCEPT: 1, FILTER_REJECT: 2, FILTER_SKIP: 3, SHOW_ALL: 0xFFFFFFFF, SHOW_ELEMENT: 1, SHOW_TEXT: 4, SHOW_COMMENT: 128 };
  _rt.blobUrls = new Map();
  _rt.workerMap = new Map();
  _rt.dispatchWorkerEvent = (id, kind, data) => {
    const w = _rt.workerMap.get(id);
    if (!w) return;
    if (kind === 'message') {
      const ev = new Event('message'); ev.data = data;
      if (typeof w.onmessage === 'function') w.onmessage(ev);
      w.dispatchEvent(ev);
    } else if (kind === 'error') {
      const ev = new Event('error'); ev.message = data;
      if (typeof w.onerror === 'function') w.onerror(ev);
      w.dispatchEvent(ev);
    }
  };
  g.document.createRange = () => { __aib_load_ext(5); return new g.Range(); };
  g.getSelection = () => { __aib_load_ext(5); if (!g.__aib_sel) g.__aib_sel = new g.Selection(); return g.__aib_sel; };
  Object.defineProperty(g, Symbol.toStringTag, { value: 'Window', configurable: true });
  _rt.rtcMap = new Map();
  _rt.dispatchRtcEvent = (peerId, kind, chId, label, data, binary, state) => {
    const pc = _rt.rtcMap.get(peerId);
    if (!pc) return;
    if (kind === 'icecandidate') {
      const ev = new Event('icecandidate');
      ev.candidate = state === 'complete' ? null : (g.RTCIceCandidate ? new g.RTCIceCandidate({ candidate: data, sdpMid: '0', sdpMLineIndex: 0 }) : { candidate: data });
      if (typeof pc.onicecandidate === 'function') pc.onicecandidate(ev);
      pc.dispatchEvent(ev);
    } else if (kind === 'iceconnectionstatechange') {
      pc.iceConnectionState = state; pc.connectionState = state;
      const ev = new Event('iceconnectionstatechange');
      if (typeof pc.oniceconnectionstatechange === 'function') pc.oniceconnectionstatechange(ev);
      pc.dispatchEvent(ev);
    } else if (kind === 'datachannel') {
      const ch = new g.RTCDataChannel(pc, chId, label, data);
      pc._channels.set(chId, ch);
      const ev = new Event('datachannel'); ev.channel = ch;
      if (typeof pc.ondatachannel === 'function') pc.ondatachannel(ev);
      pc.dispatchEvent(ev);
    } else if (kind === 'dc_open') {
      const ch = pc._channels.get(chId);
      if (ch) { ch.readyState = 'open'; const ev = new Event('open'); if (typeof ch.onopen === 'function') ch.onopen(ev); ch.dispatchEvent(ev); }
    } else if (kind === 'dc_message') {
      const ch = pc._channels.get(chId);
      if (ch) { const ev = new Event('message'); ev.data = data; if (typeof ch.onmessage === 'function') ch.onmessage(ev); ch.dispatchEvent(ev); }
    } else if (kind === 'dc_close') {
      const ch = pc._channels.get(chId);
      if (ch) { ch.readyState = 'closed'; const ev = new Event('close'); if (typeof ch.onclose === 'function') ch.onclose(ev); ch.dispatchEvent(ev); }
    }
  };
  _rt.wsMap = new Map();
  _rt.dispatchWsEvent = (id, kind, data, binary, code) => {
    const ws = _rt.wsMap.get(id);
    if (!ws) return;
    if (kind === 'message') {
      const ev = new Event('message'); ev.data = data; ev.origin = ws.url;
      if (typeof ws.onmessage === 'function') ws.onmessage(ev);
      ws.dispatchEvent(ev);
    } else if (kind === 'error') {
      const ev = new Event('error'); ev.message = data;
      if (typeof ws.onerror === 'function') ws.onerror(ev);
      ws.dispatchEvent(ev);
    } else if (kind === 'close') {
      ws.readyState = 3; _rt.wsMap.delete(id);
      const ev = new Event('close'); ev.code = code || 1000; ev.reason = data || ''; ev.wasClean = (ev.code === 1000);
      if (typeof ws.onclose === 'function') ws.onclose(ev);
      ws.dispatchEvent(ev);
    }
  };
})(globalThis);
)JS";

// Group 1: Network & Form Serialization APIs
static const char* kBootstrapNetJs = R"JS(
(function(g) {
  const _rt = g.__aib_rt, Event = _rt.Event, EventTarget = _rt.EventTarget;
  const _wrap = _rt._wrap, _pendingFetches = _rt._pendingFetches;
  class Headers {
    constructor(init) {
      this._m = new Map();
      if (init instanceof Headers) init.forEach((v, k) => this.set(k, v));
      else if (init && typeof init[Symbol.iterator] === 'function') for (const [k, v] of init) this.append(k, v);
      else if (init && typeof init === 'object') for (const [k, v] of Object.entries(init)) this.set(k, v);
    }
    get(k) { return this._m.get(String(k).toLowerCase()) ?? null; }
    set(k, v) { this._m.set(String(k).toLowerCase(), String(v)); }
    append(k, v) { const kl = String(k).toLowerCase(); this._m.set(kl, this._m.has(kl) ? this._m.get(kl) + ', ' + v : String(v)); }
    has(k) { return this._m.has(String(k).toLowerCase()); }
    delete(k) { this._m.delete(String(k).toLowerCase()); }
    forEach(cb) { for (const [k, v] of this._m) cb(v, k, this); }
    entries() { return this._m.entries(); }
    keys() { return this._m.keys(); }
    values() { return this._m.values(); }
    getSetCookie() { return []; }
    [Symbol.iterator]() { return this._m.entries(); }
  }
  // Text, bytes, blobs, forms and search parameters as something the host can send: a string or bytes.
  const _join = (chunks) => {
    const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    let at = 0;
    for (const c of chunks) { out.set(c, at); at += c.length; }
    return out;
  };
  const _bytes = _rt.bytes = (x) => {
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    if (x && x._parts) return _join(x._parts.map(_bytes));
    return new Uint8Array(__aib_utf8_encode(String(x)));
  };
  const _isBinary = (x) => x instanceof ArrayBuffer || ArrayBuffer.isView(x) || !!(x && x._parts);
  const _bodyType = (b) => typeof b === 'string' ? 'text/plain;charset=UTF-8'
    : b instanceof FormData ? 'multipart/form-data; boundary=' + b._boundary
    : b && b._pairs ? 'application/x-www-form-urlencoded;charset=UTF-8' : b && b._parts ? b.type : '';
  // What Request and Response share. Both may be read more than once.
  class Body {
    _init(body, headers) {
      Object.defineProperty(this, '_raw', { value: body ?? null, writable: true });
      this.headers = new Headers(headers); this.bodyUsed = false;
      const type = _bodyType(this._raw);
      if (type && !this.headers.has('content-type')) this.headers.set('content-type', type);
    }
    async _read() {
      this.bodyUsed = true;
      let b = this._raw;
      if (b && typeof b.getReader === 'function') {
        const reader = b.getReader(), chunks = [];
        for (let r; !(r = await reader.read()).done;) chunks.push(_bytes(r.value));
        this._raw = b = _join(chunks);
      }
      return b instanceof FormData ? b._multipart() : b ?? '';
    }
    async text() { const b = await this._read(); return _isBinary(b) ? new g.TextDecoder().decode(_bytes(b)) : String(b); }
    async json() { return JSON.parse(await this.text()); }
    async bytes() { return _bytes(await this._read()).slice(); }
    async arrayBuffer() { return (await this.bytes()).buffer; }
    async blob() { return new g.Blob([await this._read()], { type: this.headers.get('content-type') || '' }); }
    async formData() {
      if (this._raw instanceof FormData) return this._raw;
      const f = new FormData();
      for (const [k, v] of new g.URLSearchParams(await this.text())) f.append(k, v);
      return f;
    }
    get body() {
      const raw = this._raw, self = this;
      if (raw === null || typeof raw.getReader === 'function') return raw;
      let sent = false;
      return new g.ReadableStream({
        async pull(ctrl) { if (!sent) { sent = true; const b = await self.bytes(); if (b.length > 0) ctrl.enqueue(b); } ctrl.close(); }
      });
    }
  }
  class Response extends Body {
    constructor(body = null, init = {}) {
      super();
      this._init(body, init.headers);
      this.status = init.status ?? 200;
      this.statusText = init.statusText ?? '';
      this.ok = this.status >= 200 && this.status < 300;
      this.url = init.url ?? '';
      this.type = 'default'; this.redirected = false;
    }
    clone() { return Object.assign(new Response(this._raw, this), { type: this.type, redirected: this.redirected }); }
    static json(data, init = {}) {
      const r = new Response(JSON.stringify(data), init);
      if (!new Headers(init.headers).has('content-type')) r.headers.set('content-type', 'application/json');
      return r;
    }
    static error() { return Object.assign(new Response(), { type: 'error', status: 0, ok: false }); }
    static redirect(url, status = 302) { return new Response(null, { status, headers: { location: String(url) } }); }
  }
  class Request extends Body {
    constructor(input, init = {}) {
      super();
      const from = input instanceof Request ? input : null;
      this._init(init.body !== undefined ? init.body : from && from._raw, init.headers || (from && from.headers));
      this.url = new g.URL(from ? from.url : String(input), g.document.baseURI).href;
      this.method = String(init.method || (from && from.method) || 'GET').toUpperCase();
      this.mode = init.mode || (from && from.mode) || 'cors';
      this.credentials = init.credentials || (from && from.credentials) || 'same-origin';
      this.signal = init.signal || (from && from.signal) || new AbortSignal();
      this.cache = init.cache || 'default'; this.redirect = init.redirect || 'follow'; this.referrer = 'about:client';
    }
    clone() { return new Request(this); }
  }
  class AbortSignal extends EventTarget {
    constructor() { super(); this.aborted = false; this.reason = undefined; }
    static abort(reason) { const c = new AbortController(); c.abort(reason); return c.signal; }
    throwIfAborted() { if (this.aborted) throw this.reason || new DOMException('Aborted'); }
  }
  AbortSignal.timeout = (ms) => {
    const s = new AbortSignal();
    g.setTimeout(() => { s.aborted = true; s.reason = new DOMException('TimeoutError', 'TimeoutError'); s.dispatchEvent(new Event('abort')); }, Math.max(0, +ms || 0));
    return s;
  };
  AbortSignal.any = (list) => {
    const s = new AbortSignal();
    for (const sig of (list || [])) {
      if (!sig) continue;
      if (sig.aborted) { s.aborted = true; s.reason = sig.reason; return s; }
      if (sig.addEventListener) sig.addEventListener('abort', () => { if (!s.aborted) { s.aborted = true; s.reason = sig.reason; s.dispatchEvent(new Event('abort')); } });
    }
    return s;
  };
  class AbortController {
    constructor() { this.signal = new AbortSignal(); }
    abort(reason) {
      if (this.signal.aborted) return;
      this.signal.aborted = true; this.signal.reason = reason === undefined ? new DOMException('signal is aborted without reason', 'AbortError') : reason;
      this.signal.dispatchEvent(new Event('abort'));
    }
  }
  class FormData {
    constructor(form) {
      this._p = [];
      if (form && form.__id) {
        for (const cid of __aib_form_controls(form.__id)) {
          if (__aib_is_control_disabled(cid)) continue;
          const el = _wrap(cid);
          if (!el || el.disabled || !el.name) continue;
          const tag = el.tagName, type = (el.type || '').toLowerCase();
          if (tag === 'INPUT' && (type === 'checkbox' || type === 'radio')) { if (el.checked) this.append(el.name, el.value || 'on'); }
          else if (tag === 'SELECT' && el.multiple) { for (const o of el.selectedOptions) this.append(el.name, o.value); }
          else if ((tag === 'INPUT' && (type === 'submit' || type === 'button' || type === 'reset')) || tag === 'BUTTON') continue;
          else this.append(el.name, el.value);
        }
      }
    }
    get _boundary() { return this.__b ??= '----DOMScapeFormBoundary' + g.crypto.randomUUID().replace(/-/g, '').slice(0, 16); }
    _multipart() {
      const q = (t) => String(t).replace(/\r?\n|\r/g, '%0D%0A').replace(/"/g, '%22'), out = [];
      for (const [k, v] of this._p) {
        const file = v && v._parts;
        out.push('--' + this._boundary + '\r\nContent-Disposition: form-data; name="' + q(k) + '"' +
          (file ? '; filename="' + q(v.name) + '"\r\nContent-Type: ' + (v.type || 'application/octet-stream') : '') + '\r\n\r\n', file ? v : String(v), '\r\n');
      }
      out.push('--' + this._boundary + '--\r\n');
      return out.some(_isBinary) ? _join(out.map(_bytes)) : out.join('');
    }
    append(k, v, name) { this._p.push([String(k), v && v._parts ? (v.name !== undefined && name === undefined ? v : new g.File([v], name ?? 'blob', { type: v.type })) : String(v)]); }
    set(k, v, name) {
      const i = this._p.findIndex(x => x[0] === k);
      this.append(k, v, name);
      if (i < 0) return;
      this._p[i] = this._p.pop();
      this._p = this._p.filter((x, n) => n <= i || x[0] !== k);
    }
    get(k) { const f = this._p.find(x => x[0] === k); return f ? f[1] : null; }
    getAll(k) { return this._p.filter(x => x[0] === k).map(x => x[1]); }
    has(k) { return this._p.some(x => x[0] === k); }
    delete(k) { this._p = this._p.filter(x => x[0] !== k); }
    forEach(cb) { for (const [k, v] of this._p) cb(v, k, this); }
    entries() { return this._p[Symbol.iterator](); }
    keys() { return this._p.map(x => x[0])[Symbol.iterator](); }
    values() { return this._p.map(x => x[1])[Symbol.iterator](); }
    [Symbol.iterator]() { return this.entries(); }
  }
  function _serializeBody(body, hdrObj) {
    if (body == null) return undefined;
    const type = _bodyType(body);
    if (type && !Object.keys(hdrObj).some(k => k.toLowerCase() === 'content-type')) hdrObj['Content-Type'] = type;
    return body instanceof FormData ? body._multipart() : _isBinary(body) ? _bytes(body) : String(body);
  }
  class XMLHttpRequest extends EventTarget {
    constructor() {
      super();
      this.readyState = 0; this._reset();
      this.responseType = ''; this.timeout = 0; this._method = 'GET'; this._url = ''; this._async = true;
      this._reqId = 0; this._aborted = false; this._reqHeaders = {}; this.withCredentials = false;
      for (const t of ['readystatechange', 'loadstart', 'progress', 'load', 'error', 'abort', 'timeout', 'loadend']) this['on' + t] = null;
      this.upload = new EventTarget();
    }
    _reset() { this.status = 0; this.statusText = ''; this.responseText = ''; this.response = ''; this.responseXML = null; this.responseURL = ''; this._respHeaders = {}; }
    _emit(type, size = 0) {
      const ev = Object.assign(new Event(type), { target: this, currentTarget: this, lengthComputable: size > 0, loaded: size, total: size });
      try { if (typeof this['on' + type] === 'function') this['on' + type](ev); } catch (e) { console.error(String(e)); }
      this.dispatchEvent(ev);
    }
    _state(n) { this.readyState = n; this._emit('readystatechange'); }
    open(method, url, asyncFlag = true) {
      this._method = String(method || 'GET').toUpperCase(); this._url = String(url || ''); this._async = asyncFlag !== false;
      this._aborted = false; this._reqHeaders = {}; this._reset(); this._state(1);
    }
    setRequestHeader(k, v) { this._reqHeaders[String(k)] = String(v); }
    getResponseHeader(k) { return this._respHeaders[String(k).toLowerCase()] ?? null; }
    getAllResponseHeaders() { return Object.entries(this._respHeaders).map(([k, v]) => k + ': ' + v + '\r\n').join(''); }
    _finish(r) {
      if (this._aborted) return;
      this._reqId = 0;
      if (!r.ok_net) { this._reset(); this._state(4); this._emit('error'); this._emit('loadend'); return; }
      this._respHeaders = r.headers || {}; this.status = r.status || 0; this.statusText = this.status === 200 ? 'OK' : ''; this.responseURL = r.url || this._url;
      this._state(2);
      const type = this.responseType, mime = this.getResponseHeader('content-type') || '';
      if (type === 'arraybuffer') this.response = _bytes(r.body).slice().buffer;
      else if (type === 'blob') this.response = new g.Blob([r.body], { type: mime });
      else {
        const text = typeof r.body === 'string' ? r.body : new g.TextDecoder().decode(r.body);
        if (type === 'json') { try { this.response = JSON.parse(text); } catch (_) { this.response = null; } }
        else if (type === 'document' || (!type && /[/+]xml\b/.test(mime))) {
          this.responseXML = new g.DOMParser().parseFromString(text, /html/.test(mime) ? 'text/html' : 'application/xml');
          this.response = type ? this.responseXML : text;
        } else this.response = text;
        if (type === '' || type === 'text') this.responseText = text;
      }
      const size = r.body.length ?? r.body.byteLength;
      this._state(3); this._emit('progress', size); this._state(4); this._emit('load', size); this._emit('loadend', size);
    }
    send(body = null) {
      this._aborted = false;
      const hdrs = { ...this._reqHeaders };
      const data = _serializeBody(body, hdrs);
      if (!this._async) { this._finish(__aib_xhr_sync(this._method, this._url, data, hdrs, !!this.withCredentials)); return; }
      this._emit('loadstart');
      const reqId = _rt.nextFetchId++; this._reqId = reqId;
      _pendingFetches.set(reqId, { resolve() {}, reject() {}, xhr: this });
      __aib_fetch_async(reqId, this._url, { method: this._method, body: data, headers: hdrs, kind: 'xhr', credentials: this.withCredentials ? 'include' : 'same-origin' });
      if (this.timeout > 0) g.setTimeout(() => { if (this._reqId === reqId) this._stop('timeout'); }, this.timeout);
    }
    overrideMimeType() {}
    _stop(type) { _pendingFetches.delete(this._reqId); this._reqId = 0; this._aborted = true; this._reset(); this._state(4); this._emit(type); this._emit('loadend'); }
    abort() { if (this._reqId) this._stop('abort'); this._aborted = true; this.readyState = 0; }
  }
  XMLHttpRequest.UNSENT = 0; XMLHttpRequest.OPENED = 1; XMLHttpRequest.HEADERS_RECEIVED = 2;
  XMLHttpRequest.LOADING = 3; XMLHttpRequest.DONE = 4;

  const fetchImpl = function(input, init = {}) {
    const isReq = input instanceof Request;
    const url = typeof input === 'string' ? input : (input && input.url ? input.url : String(input));
    const reqId = _rt.nextFetchId++;
    const hdrObj = {};
    if (isReq && input.headers instanceof Headers) input.headers.forEach((v, k) => hdrObj[k] = v);
    if (init && init.headers) {
      if (typeof init.headers[Symbol.iterator] === 'function') for (const [k, v] of init.headers) hdrObj[k] = v;
      else Object.assign(hdrObj, init.headers);
    }
    const rawMethod = String((init && init.method) || (isReq ? input.method : 'GET'));
    const method = /^(get|head|post|put|delete|options)$/i.test(rawMethod) ? rawMethod.toUpperCase() : rawMethod;
    const rawBody = (init && init.body !== undefined) ? init.body : (isReq ? input._raw ?? undefined : undefined);
    const bodyStr = _serializeBody(rawBody, hdrObj);
    const signal = (init && init.signal) || (isReq ? input.signal : null);
    if (signal && signal.aborted) return Promise.reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
    return new Promise((resolve, reject) => {
      _pendingFetches.set(reqId, { resolve, reject, signal, url });
      if (signal) signal.addEventListener('abort', () => {
        if (_pendingFetches.delete(reqId)) reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
      });
      const mode = (init && init.mode) || (isReq ? input.mode : undefined);
      const credentials = (init && init.credentials) || (isReq ? input.credentials : undefined);
      __aib_fetch_async(reqId, url, { method, body: bodyStr, headers: hdrObj, mode, credentials });
    });
  };
  _rt.resolveFetch = function(reqId, r) {
    const entry = _pendingFetches.get(reqId);
    if (!entry) return;
    _pendingFetches.delete(reqId);
    if (entry.xhr) { entry.xhr._finish(r); return; }
    if (!r.ok_net) entry.reject(new TypeError(r.error || 'Network error'));
    else {
      const resp = new Response(r.body, { status: r.status, url: r.url, headers: r.headers });
      resp.type = r.opaque ? 'opaque' : new g.URL(r.url).origin === g.location.origin ? 'basic' : 'cors';
      resp.redirected = !r.opaque && new g.URL(entry.url, g.document.baseURI).href.split('#')[0] !== r.url.split('#')[0];
      entry.resolve(resp);
    }
  };
  g.__aib_install_props({ Headers, Request, Response, AbortSignal, AbortController, FormData, XMLHttpRequest, fetch: fetchImpl });
})(globalThis);
)JS";

// Group 2: URL / TextCodec / DOMParser APIs
static const char* kBootstrapUrlJs = R"JS(
(function(g) {
  const _wrap = g.__aib_rt._wrap;
  class URLSearchParams {
    constructor(init = '') {
      Object.defineProperty(this, '_changed', { value: null, writable: true });
      this._pairs = [];
      const safeDec = (s) => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch (_) { return s; } };
      if (typeof init === 'string') {
        const s = init.startsWith('?') ? init.slice(1) : init;
        for (const p of s.split('&')) {
          if (!p) continue;
          const eq = p.indexOf('=');
          this._pairs.push([safeDec(eq >= 0 ? p.slice(0, eq) : p), safeDec(eq >= 0 ? p.slice(eq + 1) : '')]);
        }
      } else if (Array.isArray(init)) for (const [k, v] of init) this._pairs.push([String(k), String(v)]);
      else if (init instanceof URLSearchParams) for (const [k, v] of init._pairs) this._pairs.push([k, v]);
      else if (init && typeof init === 'object') for (const [k, v] of Object.entries(init)) this._pairs.push([String(k), String(v)]);
    }
    get(k) { const f = this._pairs.find(p => p[0] === k); return f ? f[1] : null; }
    getAll(k) { return this._pairs.filter(p => p[0] === k).map(p => p[1]); }
    set(k, v) { const f = this._pairs.find(p => p[0] === k); if (f) { f[1] = String(v); this._pairs = this._pairs.filter(p => p === f || p[0] !== String(k)); } else this._pairs.push([String(k), String(v)]); if (this._changed) this._changed(); }
    append(k, v) { this._pairs.push([String(k), String(v)]); if (this._changed) this._changed(); }
    get size() { return this._pairs.length; }
    sort() { this._pairs.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0); if (this._changed) this._changed(); }
    has(k) { return this._pairs.some(p => p[0] === k); }
    delete(k) { this._pairs = this._pairs.filter(p => p[0] !== k); if (this._changed) this._changed(); }
    entries() { return this._pairs[Symbol.iterator](); }
    keys() { return this._pairs.map(p => p[0])[Symbol.iterator](); }
    values() { return this._pairs.map(p => p[1])[Symbol.iterator](); }
    forEach(cb) { for (const [k, v] of this._pairs) cb(v, k, this); }
    [Symbol.iterator]() { return this.entries(); }
    toString() {
      const enc = (t) => encodeURIComponent(t).replace(/%20/g, '+').replace(/[!'()~]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
      return this._pairs.map(([k, v]) => enc(k) + '=' + enc(v)).join('&');
    }
  }
  class URL {
    constructor(url, base) {
      const r = __aib_resolve_url(String(url), base !== undefined ? String(base) : 'about:blank');
      if (!r) throw new TypeError('Invalid URL: ' + url);
      this._set(r);
    }
    _set(r) {
      Object.defineProperty(this, '_r', { value: r, configurable: true });
      const sp = new URLSearchParams(r.search);
      sp._changed = () => { const q = sp.toString(); this._put(q ? '?' + q : '', this._r.hash, sp); };
      Object.defineProperty(this, '_sp', { value: sp, configurable: true });
    }
    _put(search, hash, sp) {
      const n = __aib_resolve_url(this._r.href.split(/[?#]/)[0] + search + hash, undefined);
      if (!n) return;
      if (sp) Object.defineProperty(this, '_r', { value: n, configurable: true }); else this._set(n);
    }
    get searchParams() { return this._sp; }
    get href() { return this._r.href; } set href(v) { const r = __aib_resolve_url(String(v), 'about:blank'); if (!r) throw new TypeError('Invalid URL: ' + v); this._set(r); }
    get origin() { return this._r.origin; }
    get search() { return this._r.search; } set search(v) { v = String(v); this._put(v && v !== '?' ? v.replace(/^\??/, '?') : '', this._r.hash); }
    get hash() { return this._r.hash; } set hash(v) { v = String(v); this._put(this._r.search, v && v !== '#' ? v.replace(/^#?/, '#') : ''); }
    get username() { return (this._r.href.match(/^[a-z][^:]*:\/\/([^/?#:@]*)(?::[^/?#@]*)?@/i) || [])[1] || ''; } get password() { return (this._r.href.match(/^[a-z][^:]*:\/\/[^/?#:@]*:([^/?#@]*)@/i) || [])[1] || ''; }
    get protocol() { return this._r.protocol; } set protocol(v) { this.href = this.href.replace(/^[^:]+:/, String(v).replace(/:?$/, ':')); }
    get host() { return this._r.host; } set host(v) { this.href = this.href.replace(/^([^:]+:\/\/(?:[^/?#@]*@)?)[^/?#]*/, (_, p) => p + v); }
    get hostname() { return this._r.hostname; } set hostname(v) { this.host = String(v) + (this.port ? ':' + this.port : ''); }
    get port() { return this._r.port; } set port(v) { this.host = this.hostname + (v === '' ? '' : ':' + v); }
    get pathname() { return this._r.pathname; } set pathname(v) { this.href = this.href.replace(/^([^:]+:\/\/[^/?#]*)[^?#]*/, (_, p) => p + String(v).replace(/^\/?/, '/')); }
    toString() { return this.href; }
    toJSON() { return this.href; }
    static canParse(u, b) { try { new URL(u, b); return true; } catch (_) { return false; } }
  }
  URL.createObjectURL = (blob) => {
    const u = 'blob:' + (g.location.origin || 'domscape') + '/' + g.crypto.randomUUID();
    if (g.__aib_rt && g.__aib_rt.blobUrls) g.__aib_rt.blobUrls.set(u, blob);
    return u;
  };
  URL.revokeObjectURL = (u) => { if (g.__aib_rt && g.__aib_rt.blobUrls) g.__aib_rt.blobUrls.delete(String(u)); };
  class TextEncoder {
    get encoding() { return 'utf-8'; }
    encode(str = '') { return new Uint8Array(__aib_utf8_encode(String(str))); }
    encodeInto(str, dest) {
      let read = 0, written = 0;
      for (const c of String(str)) {
        const b = this.encode(c);
        if (written + b.length > dest.length) break;
        dest.set(b, written); written += b.length; read += c.length;
      }
      return { read, written };
    }
  }
  class TextDecoder {
    constructor(label = 'utf-8', opts = {}) {
      const l = String(label).trim().toLowerCase();
      this.encoding = /^utf-?8$/.test(l) ? 'utf-8' : /^(latin1|iso-?8859-1|ascii|us-ascii|(windows|cp)-?1252)$/.test(l) ? 'windows-1252' : l === 'utf-16' ? 'utf-16le' : l;
      if (!['utf-8', 'windows-1252', 'utf-16le'].includes(this.encoding)) throw new RangeError('The encoding label provided (\'' + label + '\') is not supported.');
      this.fatal = !!opts.fatal; this.ignoreBOM = !!opts.ignoreBOM;
      Object.defineProperty(this, '_rest', { value: new Uint8Array(), writable: true });
    }
    decode(buf, opts = {}) {
      let b = buf == null ? new Uint8Array() : ArrayBuffer.isView(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : new Uint8Array(buf);
      if (this._rest.length) { const all = new Uint8Array(this._rest.length + b.length); all.set(this._rest); all.set(b, this._rest.length); b = all; }
      let end = b.length;
      if (opts.stream) {
        // A character split between two chunks waits for the rest of its bytes.
        if (this.encoding === 'utf-16le') end -= end % 2;
        else if (this.encoding === 'utf-8') for (let back = 1; back <= 3 && back <= b.length; back++) {
          const c = b[b.length - back];
          if (c >= 0xc0) { if (back < (c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : 2)) end -= back; break; }
          if (c < 0x80) break;
        }
      }
      this._rest = b.slice(end);
      b = b.subarray(0, end);
      let out = '';
      if (this.encoding === 'utf-8') out = __aib_utf8_decode(b);
      else if (this.encoding === 'utf-16le') for (let i = 0; i + 1 < b.length; i += 2) out += String.fromCharCode(b[i] | b[i + 1] << 8);
      else for (let i = 0; i < b.length; i++) out += String.fromCharCode(b[i]);
      if (this.fatal && out.includes('\ufffd')) throw new TypeError('The encoded data was not valid.');
      return !this.ignoreBOM && out[0] === '\ufeff' ? out.slice(1) : out;
    }
  }
  class DOMParser {
    parseFromString(html, type = 'text/html') { __aib_load_ext(6); return g.__aib_rt.dom.makeDoc(String(html), type === 'text/html'); }
  }
  g.__aib_install_props({ URL, URLSearchParams, TextEncoder, TextDecoder, DOMParser });
})(globalThis);
)JS";

// Group 3: Observers, MessageChannel & Custom Elements
static const char* kBootstrapObsJs = R"JS(
(function(g) {
  const _rt = g.__aib_rt, Event = _rt.Event, EventTarget = _rt.EventTarget;
  const _wrap = _rt._wrap, _macrotasks = _rt._macrotasks, _nodeCache = _rt._nodeCache;
  const _mutationObservers = new Set();
  const _customElements = new Map();
  const _customElementWaiters = new Map();

  function _upgradeElement(id) {
    const info = __aib_node_info(id);
    if (!info || info.nodeType !== 1) return;
    const Ctor = _customElements.get(info.tagName.toLowerCase());
    if (!Ctor) return;
    const inst = _wrap(id);
    if (!inst.__upgraded) {
      _rt.constructingCustomElId = id;
      try { new Ctor(); }
      catch (e) { console.error('[customElements]', String(e)); Object.setPrototypeOf(inst, Ctor.prototype); inst.__upgraded = true; }
      finally { _rt.constructingCustomElId = 0; }
      for (const k of Ctor.observedAttributes || []) {
        const v = inst.getAttribute(k);
        if (v != null && typeof inst.attributeChangedCallback === 'function') {
          try { inst.attributeChangedCallback(k, null, v); } catch (e) { console.error(String(e)); }
        }
      }
    }
    if (!inst.__conn && inst.isConnected) {
      inst.__conn = true;
      if (typeof inst.connectedCallback === 'function') try { inst.connectedCallback(); } catch (e) { console.error(String(e)); }
    }
  }
  function _upgradeSubtree(rootId) {
    if (_customElements.size === 0) return;
    for (const [tag] of _customElements.entries()) {
      for (const id of __aib_get_by_tag(rootId, tag)) _upgradeElement(id);
    }
  }
  _rt.customTagOf = (C) => { for (const [t, c] of _customElements) if (c === C) return t; return ''; };
  _rt.upgradeElement = _upgradeElement;
  _rt.upgradeSubtree = _upgradeSubtree;

  const customElements = {
    define(tag, Ctor) {
      const t = String(tag).toLowerCase();
      _customElements.set(t, Ctor);
      for (const id of __aib_get_by_tag(0, t)) _upgradeElement(id);
      const w = _customElementWaiters.get(t);
      if (w) { for (const r of w) r(Ctor); _customElementWaiters.delete(t); }
    },
    get(tag) { return _customElements.get(String(tag).toLowerCase()); },
    getName(C) { return _rt.customTagOf(C) || null; },
    upgrade(el) { if (el && el.__id) { _upgradeElement(el.__id); _upgradeSubtree(el.__id); } },
    whenDefined(tag) {
      const t = String(tag).toLowerCase();
      if (_customElements.has(t)) return Promise.resolve(_customElements.get(t));
      return new Promise(res => {
        let arr = _customElementWaiters.get(t);
        if (!arr) { arr = []; _customElementWaiters.set(t, arr); }
        arr.push(res);
      });
    }
  };
  _rt.customElements = customElements;

  function _drainHostToObservers() {
    const rawRecs = __aib_consume_mutations();
    if (!rawRecs || !rawRecs.length || _mutationObservers.size === 0) return false;
    let queued = false;
    for (const obs of _mutationObservers) {
      for (const r of rawRecs) {
        for (const t of obs._targets) {
          if (r.seq <= t.sinceSeq) continue;
          const hit = (t.tid === r.targetId) ||
                      (t.opts.subtree && ((t.tid === r.rootId) ||
                                          (r.rootId === __aib_get_root_node(t.tid) && __aib_contains(t.tid, r.targetId))));
          if (!hit) continue;
          if (r.kind === 'childList' && !t.opts.childList) continue;
          if (r.kind === 'attributes' && !t.opts.attributes) continue;
          if (r.kind === 'characterData' && !t.opts.characterData) continue;
          if (obs._records.length < 2048) {
            obs._records.push({
              type: r.kind, target: r.targetId === 0 ? g.document : _wrap(r.targetId),
              addedNodes: (r.added || []).map(_wrap), removedNodes: (r.removed || []).map(_wrap),
              attributeName: r.attrName || null, oldValue: r.oldValue || null
            });
            queued = true;
          }
          break;
        }
      }
    }
    return queued;
  }
  class MutationObserver {
    constructor(cb) { this._cb = cb; this._targets = []; this._records = []; }
    observe(target, opts = {}) {
      if (!target) return;
      if (_mutationObservers.size > 0) _drainHostToObservers();
      const tid = target === g.document ? 0 : target.__id;
      const existing = this._targets.find(t => t.tid === tid);
      if (existing) {
        existing.opts = opts;
      } else {
        this._targets.push({ tid, opts, sinceSeq: __aib_dom_version() });
      }
      _mutationObservers.add(this);
      __aib_set_obs_active(_mutationObservers.size);
    }
    disconnect() {
      if (_mutationObservers.size > 1) _drainHostToObservers();
      this._targets = [];
      this._records = [];
      _mutationObservers.delete(this);
      __aib_set_obs_active(_mutationObservers.size);
    }
    takeRecords() {
      if (_mutationObservers.has(this)) _drainHostToObservers();
      const r = this._records;
      this._records = [];
      return r;
    }
  }
  _rt.deliverMutations = function() {
    if (_mutationObservers.size === 0) return false;
    _drainHostToObservers();
    let delivered = false;
    for (const obs of [..._mutationObservers]) {
      if (obs._records.length > 0) {
        const batch = obs._records;
        obs._records = [];
        delivered = true;
        try { obs._cb(batch, obs); } catch (e) { console.error(String(e)); }
      }
    }
    return delivered;
  };
  class ResizeObserver {
    constructor(cb) { this._cb = cb; }
    observe(target) {
      if (typeof this._cb === 'function' && target) {
        g.queueMicrotask(() => this._cb([{ target, contentRect: target.getBoundingClientRect() }], this));
      }
    }
    unobserve() {} disconnect() {}
  }
  // Targets are looked at once when observed, then whenever the window scrolls or changes size.
  const _intersectionObservers = new Set();
  class IntersectionObserver {
    constructor(cb, opts) {
      const { root = null, rootMargin = '0px', threshold = 0 } = opts || {};
      this._cb = cb; this._seen = new Map(); this._added = []; this._records = []; this._queued = false;
      this.root = root; this.rootMargin = rootMargin;
      this.thresholds = [].concat(threshold).map(Number).sort((a, b) => a - b);
    }
    observe(target) {
      if (typeof this._cb !== 'function' || !target || this._seen.has(target)) return;
      this._seen.set(target, null); this._added.push(target);
      _intersectionObservers.add(this);
      this._deliver();
    }
    unobserve(target) { this._seen.delete(target); if (!this._seen.size) _intersectionObservers.delete(this); }
    disconnect() { this._seen.clear(); this._added = []; this._records = []; _intersectionObservers.delete(this); }
    takeRecords() { const r = this._records; this._records = []; return r; }
    _deliver() {
      if (this._queued) return;
      this._queued = true;
      g.queueMicrotask(() => {
        this._queued = false;
        const added = this._added;
        this._added = [];
        for (const t of added) if (this._seen.get(t) === null) this._look(t);
        const records = this.takeRecords();
        if (records.length) this._cb(records, this);
      });
    }
    _look(target) {
      const br = __aib_layout_rect(target.__id), w = g.innerWidth || 1280, h = g.innerHeight || 720;
      const left = Math.max(br.left, 0), top = Math.max(br.top, 0), right = Math.min(br.right, w), bottom = Math.min(br.bottom, h);
      // An empty marker at the end of a list counts as seen; something that is not displayed does not.
      const isIntersecting = (br.visible || br.width > 0 || br.height > 0) &&
        (br.width > 0 ? right > left : right >= left) && (br.height > 0 ? bottom > top : bottom >= top);
      const width = isIntersecting ? right - left : 0, height = isIntersecting ? bottom - top : 0, area = br.width * br.height;
      const intersectionRatio = area > 0 ? Math.min(1, width * height / area) : +isIntersecting;
      const step = isIntersecting ? 1 + this.thresholds.filter((t) => t <= intersectionRatio).length : 0;
      if (this._seen.get(target) === step) return;
      this._seen.set(target, step);
      const rect = (x, y, width, height) => ({ x, y, left: x, top: y, right: x + width, bottom: y + height, width, height });
      this._records.push({
        target, isIntersecting, intersectionRatio, time: g.performance.now(), rootBounds: rect(0, 0, w, h),
        boundingClientRect: rect(br.left, br.top, br.width, br.height),
        intersectionRect: isIntersecting ? rect(left, top, width, height) : rect(0, 0, 0, 0)
      });
    }
  }
  _rt.intersect = () => {
    for (const o of _intersectionObservers) {
      for (const [target, step] of o._seen) if (step !== null) o._look(target);
      if (o._records.length) o._deliver();
    }
  };
  class MessagePort extends EventTarget {
    constructor() { super(); this.onmessage = null; this._other = null; }
    postMessage(data) {
      const other = this._other;
      if (!other) return;
      _macrotasks.push(() => {
        const ev = new Event('message'); ev.data = data;
        if (typeof other.onmessage === 'function') other.onmessage(ev);
        other.dispatchEvent(ev);
      });
    }
    start() {} close() { this._other = null; }
  }
  class MessageChannel {
    constructor() {
      this.port1 = new MessagePort(); this.port2 = new MessagePort();
      this.port1._other = this.port2; this.port2._other = this.port1;
    }
  }
  g.__aib_install_props({ MutationObserver, ResizeObserver, IntersectionObserver, MessagePort, MessageChannel, customElements });
})(globalThis);
)JS";

// Group 4: Live WebSocket, SSE EventSource, BroadcastChannel, Blob/File, Zero-Pixel Media Stubs
static const char* kBootstrapStubsJs = R"JS(
(function(g) {
  const _rt = g.__aib_rt, Event = _rt.Event, EventTarget = _rt.EventTarget;
  class Blob {
    constructor(parts = [], opts = {}) { this._parts = [...parts]; this.type = String(opts.type || '').toLowerCase(); }
    get _b() { if (!g.__aib_rt.bytes) __aib_load_ext(1); return g.__aib_rt.bytes(this); }
    get size() { return this._b.length; }
    async text() { return new g.TextDecoder().decode(this._b); }
    async arrayBuffer() { return this._b.slice().buffer; }
    async bytes() { return this._b.slice(); }
    slice(from, to, type = '') { return new Blob([this._b.slice(from, to)], { type }); }
    stream() { return new g.Response(this).body; }
  }
  class File extends Blob {
    constructor(parts, name, opts = {}) { super(parts, opts); this.name = String(name || ''); this.lastModified = opts.lastModified || Date.now(); }
  }
  const _bcMap = new Map();
  class BroadcastChannel extends EventTarget {
    constructor(name) {
      super(); this.name = String(name || ''); this.onmessage = null; this._closed = false;
      let set = _bcMap.get(this.name); if (!set) { set = new Set(); _bcMap.set(this.name, set); }
      set.add(this);
    }
    postMessage(data) {
      if (this._closed) return;
      const set = _bcMap.get(this.name); if (!set) return;
      const payload = g.structuredClone(data);
      for (const peer of set) {
        if (peer === this || peer._closed) continue;
        g.queueMicrotask(() => {
          const ev = new Event('message'); ev.data = payload;
          if (typeof peer.onmessage === 'function') peer.onmessage(ev);
          peer.dispatchEvent(ev);
        });
      }
    }
    close() { this._closed = true; const set = _bcMap.get(this.name); if (set) set.delete(this); }
  }
  class WebSocket extends EventTarget {
    constructor(url) {
      super(); this.url = String(url || ''); this.readyState = 0; this.binaryType = 'arraybuffer';
      this.onopen = null; this.onmessage = null; this.onerror = null; this.onclose = null;
      this._id = 0;
      const r = __aib_ws_open(this.url);
      if (r && r.id > 0) {
        this._id = r.id; this.readyState = 1; _rt.wsMap.set(this._id, this);
        g.queueMicrotask(() => {
          const ev = new Event('open');
          if (typeof this.onopen === 'function') this.onopen(ev);
          this.dispatchEvent(ev);
        });
      } else {
        this.readyState = 3;
        const msg = (r && r.error) || 'WebSocket connection failed';
        g.queueMicrotask(() => {
          const ee = new Event('error'); ee.message = msg;
          if (typeof this.onerror === 'function') this.onerror(ee);
          this.dispatchEvent(ee);
          const ce = new Event('close'); ce.code = 1006; ce.reason = msg; ce.wasClean = false;
          if (typeof this.onclose === 'function') this.onclose(ce);
          this.dispatchEvent(ce);
        });
      }
    }
    send(data) {
      if (this.readyState !== 1 || !this._id) throw new DOMException('WebSocket is not open', 'InvalidStateError');
      const isBin = (data instanceof ArrayBuffer) || ArrayBuffer.isView(data);
      const payload = isBin ? (data instanceof ArrayBuffer ? data : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)) : String(data);
      const err = __aib_ws_send(this._id, payload, isBin);
      if (err) throw new DOMException(err, 'SecurityError');
    }
    close(code = 1000, reason = '') {
      if (this.readyState >= 2) return;
      this.readyState = 3;
      if (this._id) { _rt.wsMap.delete(this._id); __aib_ws_close(this._id, code, String(reason)); this._id = 0; }
      const ce = new Event('close'); ce.code = code; ce.reason = String(reason); ce.wasClean = (code === 1000);
      if (typeof this.onclose === 'function') this.onclose(ce);
      this.dispatchEvent(ce);
    }
  }
  WebSocket.CONNECTING = 0; WebSocket.OPEN = 1; WebSocket.CLOSING = 2; WebSocket.CLOSED = 3;
  class EventSource extends EventTarget {
    constructor(url) {
      super(); this.url = String(url || ''); this.readyState = 0;
      this.onopen = null; this.onmessage = null; this.onerror = null; this._closed = false;
      g.fetch(this.url, { headers: { Accept: 'text/event-stream' } }).then(r => r.text()).then(txt => {
        if (this._closed) return;
        this.readyState = 1;
        const oe = new Event('open'); if (typeof this.onopen === 'function') this.onopen(oe); this.dispatchEvent(oe);
        let evName = 'message', dataLines = [], lastId = '';
        for (const rawLine of txt.split(/\r?\n/)) {
          if (rawLine === '') {
            if (dataLines.length > 0) {
              const ev = new Event(evName); ev.data = dataLines.join('\n'); ev.lastEventId = lastId; ev.origin = this.url;
              if (evName === 'message' && typeof this.onmessage === 'function') this.onmessage(ev);
              this.dispatchEvent(ev);
            }
            evName = 'message'; dataLines = [];
          } else if (rawLine.startsWith('event:')) evName = rawLine.slice(6).trim();
          else if (rawLine.startsWith('data:')) dataLines.push(rawLine.slice(5).replace(/^ /, ''));
          else if (rawLine.startsWith('id:')) lastId = rawLine.slice(3).trim();
        }
        if (dataLines.length > 0) {
          const ev = new Event(evName); ev.data = dataLines.join('\n'); ev.lastEventId = lastId; ev.origin = this.url;
          if (evName === 'message' && typeof this.onmessage === 'function') this.onmessage(ev);
          this.dispatchEvent(ev);
        }
        this.readyState = 2;
      }).catch(() => {
        if (this._closed) return;
        this.readyState = 2;
        const ee = new Event('error'); if (typeof this.onerror === 'function') this.onerror(ee); this.dispatchEvent(ee);
      });
    }
    close() { this._closed = true; this.readyState = 2; }
  }
  EventSource.CONNECTING = 0; EventSource.OPEN = 1; EventSource.CLOSED = 2;
  class Worker extends EventTarget {
    constructor(url) {
      super(); this.onmessage = null; this.onerror = null; this._id = 0; this._terminated = false;
      const u = String(url || '');
      let inlineSrc = null;
      if (u.startsWith('blob:') && _rt.blobUrls && _rt.blobUrls.has(u)) {
        const b = _rt.blobUrls.get(u);
        if (b && Array.isArray(b._parts)) {
          inlineSrc = b._parts.map(p => (typeof p === 'string' ? p : new g.TextDecoder().decode(p))).join('');
        }
      }
      const r = inlineSrc !== null ? __aib_worker_spawn(inlineSrc, true) : __aib_worker_spawn(u, false);
      if (r && r.id) {
        this._id = r.id;
        _rt.workerMap.set(r.id, this);
        g.queueMicrotask(() => __aib_worker_poll());
      } else {
        const msg = (r && r.error) || 'Worker spawn failed';
        g.queueMicrotask(() => { const ev = new Event('error'); ev.message = msg; if (typeof this.onerror === 'function') this.onerror(ev); this.dispatchEvent(ev); });
      }
    }
    postMessage(data) {
      if (this._terminated || !this._id) return;
      __aib_worker_post(this._id, JSON.stringify(data === undefined ? null : data));
      g.queueMicrotask(() => __aib_worker_poll());
    }
    terminate() {
      this._terminated = true;
      if (this._id) { _rt.workerMap.delete(this._id); __aib_worker_terminate(this._id); this._id = 0; }
    }
  }
  function Image(w, h) {
    const el = g.document.createElement('img');
    if (w !== undefined) el.width = w;
    if (h !== undefined) el.height = h;
    return el;
  }
  Image.prototype = g.HTMLImageElement.prototype;
  class FileReader extends g.EventTarget {
    constructor() { super(); this.readyState = 0; this.result = this.error = null; }
    _read(blob, get) {
      this.readyState = 1; this.result = null;
      const run = this._run = {}, fire = (t) => { const e = new Event(t); const h = this['on' + t]; if (typeof h === 'function') h.call(this, e); this.dispatchEvent(e); };
      setTimeout(async () => {
        const r = await get(blob);
        if (this._run !== run) return;
        this.result = r; this.readyState = 2; fire('load'); fire('loadend');
      });
    }
    readAsText(b, enc) { this._read(b, async () => new g.TextDecoder(enc).decode(await b.bytes())); }
    readAsArrayBuffer(b) { this._read(b, () => b.arrayBuffer()); }
    readAsBinaryString(b) { this._read(b, async () => new g.TextDecoder('latin1').decode(await b.bytes())); }
    readAsDataURL(b) {
      this._read(b, async () => {
        let s = '';
        for (const c of await b.bytes()) s += String.fromCharCode(c);
        return 'data:' + (b.type || 'application/octet-stream') + ';base64,' + g.btoa(s);
      });
    }
    abort() { this._run = null; this.readyState = 2; }
  }
  class FontFace {
    constructor(family, source, descriptors) {
      this.family = String(family || '');
      this._source = source;
      this.status = 'unloaded';
      this.weight = (descriptors && descriptors.weight) || 'normal';
      this.style = (descriptors && descriptors.style) || 'normal';
    }
    load() {
      if (this.status === 'loaded') return Promise.resolve(this);
      const ok = __aib_font_load(this.family, this._source);
      this.status = ok ? 'loaded' : 'error';
      if (ok) return Promise.resolve(this);
      return Promise.reject(new DOMException('FontFace failed to load: ' + this.family, 'NetworkError'));
    }
  }
  g.__aib_install_props({ Blob, File, BroadcastChannel, WebSocket, EventSource, Worker, Image, FontFace, FileReader });
})(globalThis);
)JS";

// Group 5: Modern Web Platform APIs (WebAssembly, IndexedDB, Streams, CacheStorage, PerformanceObserver)
static const char* kBootstrapPlatformJs = R"JS(
(function(g) {
  function _wrapWasm(bytes, importObj) {
    const ab = bytes instanceof ArrayBuffer ? bytes : (bytes && bytes.buffer ? bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) : new Uint8Array(bytes).buffer);
    const flatImports = {};
    if (importObj && typeof importObj === 'object') {
      for (const mod of Object.keys(importObj)) {
        const ns = importObj[mod];
        if (ns && typeof ns === 'object') {
          for (const k of Object.keys(ns)) flatImports[mod + '.' + k] = ns[k];
        }
      }
    }
    const r = __aib_wasm_instantiate(ab, flatImports);
    if (!r || r.error) throw new Error((r && r.error) || 'WebAssembly instantiation failed');
    const id = r.id;
    const exports = {};
    for (const ex of (r.exports || [])) {
      if (ex.kind === 0) {
        exports[ex.name] = (...args) => __aib_wasm_call(id, ex.name, args);
      } else if (ex.kind === 2) {
        exports[ex.name] = {
          get buffer() { return __aib_wasm_mem_read(id); },
          grow(delta) { return __aib_wasm_mem_grow(id, delta); }
        };
      }
    }
    return { _id: id, exports };
  }
  const WebAssembly = {
    validate(bytes) {
      const ab = bytes instanceof ArrayBuffer ? bytes : (bytes && bytes.buffer ? bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) : new Uint8Array(bytes).buffer);
      return __aib_wasm_validate(ab);
    },
    compile(bytes) {
      if (!WebAssembly.validate(bytes)) return Promise.reject(new Error('Invalid WebAssembly module'));
      return Promise.resolve({ _bytes: bytes });
    },
    instantiate(src, importObj = {}) {
      try {
        if (src && src._bytes) return Promise.resolve(_wrapWasm(src._bytes, importObj));
        const inst = _wrapWasm(src, importObj);
        return Promise.resolve({ module: { _bytes: src }, instance: inst });
      } catch (e) { return Promise.reject(e); }
    },
    Memory: class Memory {
      constructor(desc = {}) { this._buf = new ArrayBuffer(((desc.initial || 1) * 65536)); }
      get buffer() { return this._buf; }
      grow(d) {
        const old = this._buf.byteLength / 65536;
        const n = new ArrayBuffer((old + d) * 65536);
        new Uint8Array(n).set(new Uint8Array(this._buf));
        this._buf = n; return old;
      }
    }
  };

  class IDBKeyRange {
    constructor(lo, hi, loOpen, hiOpen) { this.lower = lo; this.upper = hi; this.lowerOpen = !!loOpen; this.upperOpen = !!hiOpen; }
    includes(k) {
      if (this.lower !== undefined && (this.lowerOpen ? k <= this.lower : k < this.lower)) return false;
      if (this.upper !== undefined && (this.upperOpen ? k >= this.upper : k > this.upper)) return false;
      return true;
    }
    static only(v) { return new IDBKeyRange(v, v, false, false); }
    static lowerBound(v, open = false) { return new IDBKeyRange(v, undefined, open, false); }
    static upperBound(v, open = false) { return new IDBKeyRange(undefined, v, false, open); }
    static bound(lo, hi, loOpen = false, hiOpen = false) { return new IDBKeyRange(lo, hi, loOpen, hiOpen); }
  }
  const _idbStore = new Map();
  function _mkReq() {
    return { result: undefined, error: null, readyState: 'pending', onsuccess: null, onerror: null,
      _done(val) { this.result = val; this.readyState = 'done'; if (typeof this.onsuccess === 'function') this.onsuccess({ target: this }); }
    };
  }
  const indexedDB = {
    open(name, version = 1) {
      const req = _mkReq();
      req.onupgradeneeded = null;
      g.queueMicrotask(() => {
        let meta = _idbStore.get(name);
        const oldVer = meta ? meta.version : 0;
        const isUpgrade = !meta || version > meta.version;
        if (!meta) { meta = { version: version || 1, stores: new Map() }; _idbStore.set(name, meta); }
        meta.version = Math.max(meta.version, version || 1);
        const db = {
          name, version: meta.version,
          get objectStoreNames() { return [...meta.stores.keys()]; },
          createObjectStore(sname, opts = {}) {
            const st = { keyPath: opts.keyPath || null, autoIncrement: !!opts.autoIncrement, nextKey: 1, data: new Map() };
            meta.stores.set(sname, st);
            return _wrapStore(st);
          },
          deleteObjectStore(sname) { meta.stores.delete(sname); },
          transaction() {
            const tx = { oncomplete: null, onerror: null,
              objectStore(sname) { const st = meta.stores.get(sname); if (!st) throw new DOMException('NotFoundError'); return _wrapStore(st); }
            };
            g.queueMicrotask(() => { if (typeof tx.oncomplete === 'function') tx.oncomplete({ target: tx }); });
            return tx;
          },
          close() {}
        };
        function _wrapStore(st) {
          return {
            put(val, key) {
              const r = _mkReq();
              let k = key !== undefined ? key : (st.keyPath ? val[st.keyPath] : (st.autoIncrement ? st.nextKey++ : undefined));
              st.data.set(k, g.structuredClone(val));
              g.queueMicrotask(() => r._done(k));
              return r;
            },
            add(val, key) { return this.put(val, key); },
            get(key) { const r = _mkReq(); g.queueMicrotask(() => r._done(st.data.has(key) ? g.structuredClone(st.data.get(key)) : undefined)); return r; },
            getAll(query) {
              const r = _mkReq();
              const out = [];
              for (const [k, v] of st.data.entries()) {
                if (!query || (query instanceof IDBKeyRange ? query.includes(k) : k === query)) out.push(g.structuredClone(v));
              }
              g.queueMicrotask(() => r._done(out));
              return r;
            },
            delete(key) { const r = _mkReq(); st.data.delete(key); g.queueMicrotask(() => r._done(undefined)); return r; },
            clear() { const r = _mkReq(); st.data.clear(); g.queueMicrotask(() => r._done(undefined)); return r; },
            count() { const r = _mkReq(); g.queueMicrotask(() => r._done(st.data.size)); return r; },
            createIndex() { return {}; }
          };
        }
        req.result = db;
        if (isUpgrade && typeof req.onupgradeneeded === 'function') req.onupgradeneeded({ target: req, oldVersion: oldVer, newVersion: db.version });
        req._done(db);
      });
      return req;
    },
    deleteDatabase(name) { const r = _mkReq(); _idbStore.delete(name); g.queueMicrotask(() => r._done(undefined)); return r; }
  };

  const _deferred = () => {
    const d = {};
    d.promise = new Promise((resolve, reject) => { d.resolve = resolve; d.reject = reject; });
    d.promise.catch(() => {});
    return d;
  };
  class ReadableStream {
    constructor(src = {}, { highWaterMark = 1 } = {}) {
      const s = { q: [], reads: [], state: 'open', src: src || {}, pulling: false, again: false, started: false, end: _deferred(), max: highWaterMark };
      Object.defineProperty(this, '_s', { value: s });
      this.locked = false;
      const settle = (state) => { s.state = state; if (state === 'closed') s.end.resolve(); else s.end.reject(s.error); };
      s.close = () => {
        if (s.state !== 'open') return;
        settle('closed');
        for (const r of s.reads.splice(0)) r.resolve({ value: undefined, done: true });
      };
      s.fail = (e) => {
        if (s.state !== 'open') return;
        s.error = e; s.q = []; settle('errored');
        for (const r of s.reads.splice(0)) r.reject(e);
      };
      s.ctrl = {
        get desiredSize() { return s.state === 'errored' ? null : s.state === 'closed' ? 0 : s.max - s.q.length; },
        enqueue: (chunk) => {
          if (s.state !== 'open' || s.closing) throw new TypeError('The stream is closed');
          if (s.reads.length) s.reads.shift().resolve({ value: chunk, done: false }); else s.q.push(chunk);
          s.pull();
        },
        close: () => {
          if (s.state !== 'open' || s.closing) throw new TypeError('The stream is closed');
          s.closing = true;
          if (!s.q.length) s.close();
        },
        error: s.fail
      };
      s.pull = () => {
        if (!s.started || s.state !== 'open' || s.closing || !s.src.pull || (s.q.length >= s.max && !s.reads.length)) return;
        if (s.pulling) { s.again = true; return; }
        s.pulling = true;
        new Promise((r) => r(s.src.pull(s.ctrl))).then(() => { s.pulling = false; if (s.again) { s.again = false; s.pull(); } }, s.fail);
      };
      const started = s.src.start ? s.src.start(s.ctrl) : undefined;
      Promise.resolve(started).then(() => { s.started = true; s.pull(); }, s.fail);
    }
    static from(items) {
      const it = items[Symbol.asyncIterator] ? items[Symbol.asyncIterator]() : items[Symbol.iterator]();
      return new ReadableStream({
        async pull(c) { const r = await it.next(); if (r.done) c.close(); else c.enqueue(await r.value); },
        async cancel(why) { if (it.return) await it.return(why); }
      });
    }
    getReader(opts) {
      if (opts && opts.mode === 'byob') throw new TypeError('BYOB readers are not supported');
      if (this.locked) throw new TypeError('ReadableStream is locked');
      this.locked = true;
      const s = this._s, stream = this;
      let released = false;
      return {
        closed: s.end.promise,
        read() {
          if (released) return Promise.reject(new TypeError('The reader was released'));
          if (s.q.length) {
            const value = s.q.shift();
            if (s.closing && !s.q.length) s.close(); else s.pull();
            return Promise.resolve({ value, done: false });
          }
          if (s.state === 'closed') return Promise.resolve({ value: undefined, done: true });
          if (s.state === 'errored') return Promise.reject(s.error);
          const d = _deferred();
          s.reads.push(d); s.pull();
          return d.promise;
        },
        releaseLock() { if (!released) { released = true; stream.locked = false; } },
        cancel(why) { return stream._cancel(why); }
      };
    }
    async _cancel(why) {
      const s = this._s;
      if (s.state === 'errored') throw s.error;
      if (s.state === 'closed') return;
      s.q = []; s.close();
      if (s.src.cancel) await s.src.cancel(why);
    }
    cancel(why) { return this.locked ? Promise.reject(new TypeError('ReadableStream is locked')) : this._cancel(why); }
    async pipeTo(dest, opts = {}) {
      const r = this.getReader(), w = dest.getWriter();
      try {
        for (let c; !(c = await r.read()).done;) { await w.ready; await w.write(c.value); }
        if (!opts.preventClose) await w.close();
      } catch (e) {
        if (!opts.preventAbort) await w.abort(e).catch(() => {});
        if (!opts.preventCancel) await r.cancel(e).catch(() => {});
        throw e;
      } finally { r.releaseLock(); w.releaseLock(); }
    }
    pipeThrough(tr, opts) { this.pipeTo(tr.writable, opts).catch(() => {}); return tr.readable; }
    tee() {
      const r = this.getReader(), open = new Set();
      let reading = null;
      const pull = () => reading ??= r.read().then(({ value, done }) => {
        reading = null;
        for (const c of open) if (done) c.close(); else c.enqueue(value);
      }, (e) => { for (const c of open) c.error(e); });
      const branch = () => {
        let c;
        return new ReadableStream({
          start(ctrl) { c = ctrl; open.add(c); }, pull,
          cancel(why) { open.delete(c); if (!open.size) return r.cancel(why); }
        });
      };
      return [branch(), branch()];
    }
    async *[Symbol.asyncIterator]() {
      const r = this.getReader();
      try { for (let c; !(c = await r.read()).done;) yield c.value; } finally { if (this._s.state === 'open') await r.cancel(); r.releaseLock(); }
    }
    values() { return this[Symbol.asyncIterator](); }
  }
  class WritableStream {
    constructor(sink = {}) {
      const s = { sink: sink || {}, state: 'open', end: _deferred() };
      Object.defineProperty(this, '_s', { value: s });
      this.locked = false;
      s.fail = (e) => { if (s.state === 'open') { s.state = 'errored'; s.error = e; s.end.reject(e); } };
      s.ctrl = { error: s.fail, signal: new g.AbortController().signal };
      s.last = new Promise((r) => r(s.sink.start ? s.sink.start(s.ctrl) : undefined));
      s.last.catch(s.fail);
      // Writes run one after the other; the first failure fails the ones behind it.
      s.run = (fn) => {
        const p = s.last.then(() => { if (s.state === 'errored') throw s.error; return fn(); });
        s.last = p; p.catch(s.fail);
        return p;
      };
    }
    getWriter() {
      if (this.locked) throw new TypeError('WritableStream is locked');
      const stream = this, s = this._s;
      stream.locked = true;
      return {
        get ready() { return s.last.catch(() => {}).then(() => {}); },
        closed: s.end.promise,
        get desiredSize() { return s.state === 'open' ? 1 : s.state === 'closed' ? 0 : null; },
        write(chunk) { return s.state === 'closed' ? Promise.reject(new TypeError('The stream is closed')) : s.run(() => s.sink.write ? s.sink.write(chunk, s.ctrl) : undefined).then(() => {}); },
        close() {
          const p = s.run(() => s.sink.close ? s.sink.close() : undefined).then(() => { s.end.resolve(); });
          if (s.state === 'open') s.state = 'closed';
          return p;
        },
        abort(why) { return stream._abort(why); },
        releaseLock() { stream.locked = false; }
      };
    }
    async _abort(why) { const s = this._s; if (s.state !== 'open') return; s.fail(why); if (s.sink.abort) await s.sink.abort(why); }
    abort(why) { return this._abort(why); }
    close() { const w = this.getWriter(), p = w.close(); w.releaseLock(); return p; }
  }
  class TransformStream {
    constructor(tr = {}) {
      tr = tr || {};
      let c;
      this.readable = new ReadableStream({ start(rc) { c = rc; }, cancel: (why) => tr.cancel && tr.cancel(why) });
      const ctrl = {
        enqueue: (x) => c.enqueue(x), get desiredSize() { return c.desiredSize; },
        error: (e) => c.error(e), terminate: () => c.close()
      };
      const guard = async (fn) => { try { return await fn(); } catch (e) { c.error(e); throw e; } };
      this.writable = new WritableStream({
        start: () => tr.start && tr.start(ctrl),
        write: (chunk) => guard(() => tr.transform ? tr.transform(chunk, ctrl) : ctrl.enqueue(chunk)),
        close: () => guard(async () => { if (tr.flush) await tr.flush(ctrl); c.close(); }),
        abort: (why) => c.error(why)
      });
    }
  }
  class TextDecoderStream extends TransformStream {
    constructor(enc = 'utf-8', opts) {
      const d = new g.TextDecoder(enc, opts), put = (c, t) => { if (t) c.enqueue(t); };
      super({ transform(chunk, c) { put(c, d.decode(chunk, { stream: true })); }, flush(c) { put(c, d.decode()); } });
      this.encoding = d.encoding;
    }
  }
  class TextEncoderStream extends TransformStream {
    constructor() { const e = new g.TextEncoder(); super({ transform(chunk, c) { c.enqueue(e.encode(chunk)); } }); this.encoding = 'utf-8'; }
  }
  const _cacheMap = new Map();
  const caches = {
    open(name) {
      if (!_cacheMap.has(name)) _cacheMap.set(name, new Map());
      const m = _cacheMap.get(name);
      return Promise.resolve({
        put(req, resp) { const k = typeof req === 'string' ? req : req.url; m.set(k, resp.clone ? resp.clone() : resp); return Promise.resolve(); },
        match(req) { const k = typeof req === 'string' ? req : req.url; return Promise.resolve(m.has(k) ? m.get(k) : undefined); },
        delete(req) { const k = typeof req === 'string' ? req : req.url; return Promise.resolve(m.delete(k)); },
        keys() { return Promise.resolve([...m.keys()]); }
      });
    },
    has(name) { return Promise.resolve(_cacheMap.has(name)); },
    delete(name) { return Promise.resolve(_cacheMap.delete(name)); },
    keys() { return Promise.resolve([..._cacheMap.keys()]); }
  };
  class PerformanceObserver {
    constructor(cb) { this._cb = cb; this._types = null; }
    observe(opts) {
      if (opts && Array.isArray(opts.entryTypes)) this._types = opts.entryTypes.slice();
      else if (opts && opts.type) this._types = [opts.type];
      if (!g.__aib_perf_obs) g.__aib_perf_obs = [];
      if (!g.__aib_perf_obs.includes(this)) g.__aib_perf_obs.push(this);
    }
    disconnect() { if (g.__aib_perf_obs) g.__aib_perf_obs = g.__aib_perf_obs.filter(o => o !== this); }
    takeRecords() { return (g.__aib_perf_entries || []).slice(); }
  }
  PerformanceObserver.supportedEntryTypes = ['mark', 'measure', 'navigation', 'resource'];
  class ImageData {
    constructor(a, b, c) {
      if (a instanceof Uint8ClampedArray) {
        this.width = b | 0;
        this.height = (c != null ? c : ((a.length / 4) / (this.width || 1))) | 0;
        this.data = a;
      } else {
        this.width = Math.max(1, a | 0);
        this.height = Math.max(1, b | 0);
        this.data = new Uint8ClampedArray(this.width * this.height * 4);
      }
    }
  }
  class Path2D {
    constructor(src) { this._ops = (src && src._ops) ? src._ops.slice() : []; }
    addPath(p) { if (p && p._ops) this._ops.push(...p._ops); }
    moveTo(x, y) { this._ops.push(['moveTo', x, y]); }
    lineTo(x, y) { this._ops.push(['lineTo', x, y]); }
    rect(x, y, w, h) { this._ops.push(['rect', x, y, w, h]); }
    arc(x, y, r, s, e, ccw) { this._ops.push(['arc', x, y, r, s, e, !!ccw]); }
    closePath() { this._ops.push(['closePath']); }
  }
  const _glModeName = (m) => ({ 0: 'POINTS', 1: 'LINES', 2: 'LINE_LOOP', 3: 'LINE_STRIP', 4: 'TRIANGLES', 5: 'TRIANGLE_STRIP', 6: 'TRIANGLE_FAN' }[m] || String(m));
  g.__aib_rt.createCanvasCtx = function(canvas, rawType, opts) {
    const id = canvas.__id;
    const t = String(rawType || '2d').toLowerCase();
    const norm = (t === 'experimental-webgl') ? 'webgl' : t;
    __aib_canvas_init(id, canvas.width, canvas.height, norm);
    if (norm === 'webgl' || norm === 'webgl2') {
      let _gid = 1;
      const _uniNames = new Map();
      const glBase = {
        canvas,
        drawingBufferWidth: canvas.width,
        drawingBufferHeight: canvas.height,
        COLOR_BUFFER_BIT: 0x4000, DEPTH_BUFFER_BIT: 0x0100, STENCIL_BUFFER_BIT: 0x0400,
        POINTS: 0, LINES: 1, LINE_LOOP: 2, LINE_STRIP: 3, TRIANGLES: 4, TRIANGLE_STRIP: 5, TRIANGLE_FAN: 6,
        ARRAY_BUFFER: 0x8892, ELEMENT_ARRAY_BUFFER: 0x8893,
        STATIC_DRAW: 0x88E4, DYNAMIC_DRAW: 0x88E8,
        VERTEX_SHADER: 0x8B31, FRAGMENT_SHADER: 0x8B30,
        COMPILE_STATUS: 0x8B81, LINK_STATUS: 0x8B82,
        FRAMEBUFFER_COMPLETE: 0x8CD5,
        RGBA: 0x1908, UNSIGNED_BYTE: 0x1401, FLOAT: 0x1406,
        VERSION: 0x1F02, VENDOR: 0x1F00, RENDERER: 0x1F01, SHADING_LANGUAGE_VERSION: 0x8B8C,
        MAX_TEXTURE_SIZE: 0x0D33, MAX_VERTEX_ATTRIBS: 0x8869, MAX_VIEWPORT_DIMS: 0x0D3A, VIEWPORT: 0x0BA2,
        getParameter(p) {
          if (p === 0x1F02) return norm === 'webgl2' ? 'WebGL 2.0 (DOMScape PseudoGL)' : 'WebGL 1.0 (DOMScape PseudoGL)';
          if (p === 0x1F00 || p === 0x9245) return 'DOMScape';
          if (p === 0x1F01 || p === 0x9246) return 'DOMScape Zero-Chrome Software WebGL2';
          if (p === 0x8B8C) return norm === 'webgl2' ? 'WebGL GLSL ES 3.00' : 'WebGL GLSL ES 1.00';
          if (p === 0x0D33) return 4096;
          if (p === 0x8869) return 16;
          if (p === 0x0D3A) return new Int32Array([2048, 2048]);
          if (p === 0x0BA2) return new Int32Array([0, 0, canvas.width, canvas.height]);
          return 0;
        },
        getExtension(name) {
          if (name === 'WEBGL_debug_renderer_info') return { UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246 };
          return null;
        },
        getSupportedExtensions: () => ['WEBGL_debug_renderer_info'],
        isContextLost: () => false,
        getContextAttributes: () => Object.assign({ alpha: true, depth: true, antialias: false }, opts || {}),
        createShader: (type) => ({ __glId: _gid++, type }),
        shaderSource: (sh, src) => { if (sh) __aib_webgl_op(id, 'shaderSource', sh.__glId || 0, String(src || ''), sh.type | 0); },
        compileShader: (sh) => { if (sh) __aib_webgl_op(id, 'compileShader', sh.__glId || 0); },
        getShaderParameter: (sh, p) => {
          if (sh && (p | 0) === 0x8B81) return !!__aib_webgl_query(id, 'shaderStatus', sh.__glId || 0);
          return true;
        },
        getShaderInfoLog: (sh) => sh ? String(__aib_webgl_query(id, 'shaderLog', sh.__glId || 0) || '') : '',
        createProgram: () => ({ __glId: _gid++ }),
        attachShader: (pr, sh) => { if (pr && sh) __aib_webgl_op(id, 'attachShader', pr.__glId || 0, sh.__glId || 0); },
        bindAttribLocation: (pr, idx, name) => { if (pr) __aib_webgl_op(id, 'bindAttribLocation', pr.__glId || 0, idx | 0, String(name || '')); },
        linkProgram: (pr) => { if (pr) __aib_webgl_op(id, 'linkProgram', pr.__glId || 0); },
        useProgram: (pr) => { __aib_webgl_op(id, 'useProgram', pr ? (pr.__glId || 0) : 0); },
        getProgramParameter: (pr, p) => {
          if (pr && (p | 0) === 0x8B82) return !!__aib_webgl_query(id, 'programStatus', pr.__glId || 0);
          return true;
        },
        getProgramInfoLog: (pr) => pr ? String(__aib_webgl_query(id, 'programLog', pr.__glId || 0) || '') : '',
        createBuffer: () => ({ __glId: _gid++ }),
        bindBuffer: (target, buf) => { __aib_webgl_op(id, 'bindBuffer', target | 0, buf ? (buf.__glId || 0) : 0); },
        bufferData: (target, data) => {
          if (typeof data === 'number') __aib_webgl_op(id, 'bufferData', target | 0, data | 0);
          else if (data && data.byteLength != null) __aib_webgl_op(id, 'bufferData', target | 0, data);
          else __aib_webgl_op(id, 'bufferData', target | 0, 0);
        },
        vertexAttribPointer: (loc, size, type, norm, stride, offset) => {
          __aib_webgl_op(id, 'vertexAttribPointer', loc | 0, size | 0, type | 0, stride | 0, offset | 0);
        },
        enableVertexAttribArray: (loc) => { __aib_webgl_op(id, 'enableVertexAttrib', loc | 0, true); },
        disableVertexAttribArray: (loc) => { __aib_webgl_op(id, 'enableVertexAttrib', loc | 0, false); },
        vertexAttrib3f: (loc, x, y, z) => { __aib_webgl_op(id, 'genericAttrib', loc | 0, +x || 0, +y || 0, +z || 0, 1); },
        vertexAttrib4f: (loc, x, y, z, w) => { __aib_webgl_op(id, 'genericAttrib', loc | 0, +x || 0, +y || 0, +z || 0, +w || 0); },
        enable: (cap) => {
          const c = cap | 0;
          if (c === 0x0B71) __aib_webgl_op(id, 'depthTest', true);
          else if (c === 0x0BE2) __aib_webgl_op(id, 'blend', true);
          else if (c === 0x0B44) __aib_webgl_op(id, 'cull', true);
          else if (c === 0x0C11) __aib_webgl_op(id, 'scissorEnable', true);
        },
        disable: (cap) => {
          const c = cap | 0;
          if (c === 0x0B71) __aib_webgl_op(id, 'depthTest', false);
          else if (c === 0x0BE2) __aib_webgl_op(id, 'blend', false);
          else if (c === 0x0B44) __aib_webgl_op(id, 'cull', false);
          else if (c === 0x0C11) __aib_webgl_op(id, 'scissorEnable', false);
        },
        blendFunc: (src, dst) => __aib_webgl_op(id, 'blendFunc', src | 0, dst | 0),
        cullFace: (mode) => __aib_webgl_op(id, 'cullFace', mode | 0),
        depthMask: (flag) => __aib_webgl_op(id, 'depthMask', !!flag),
        colorMask: (r, g2, b, a) => __aib_webgl_op(id, 'colorMask', !!r, !!g2, !!b, !!a),
        scissor: (x, y, w, h) => __aib_webgl_op(id, 'scissor', x | 0, y | 0, w | 0, h | 0),
        DEPTH_TEST: 0x0B71, BLEND: 0x0BE2, CULL_FACE: 0x0B44, SCISSOR_TEST: 0x0C11,
        FRONT: 0x0404, BACK: 0x0405, FRONT_AND_BACK: 0x0408,
        ZERO: 0, ONE: 1, SRC_COLOR: 0x0300, ONE_MINUS_SRC_COLOR: 0x0301,
        SRC_ALPHA: 0x0302, ONE_MINUS_SRC_ALPHA: 0x0303, DST_ALPHA: 0x0304, ONE_MINUS_DST_ALPHA: 0x0305,
        TEXTURE_2D: 0x0DE1, TEXTURE0: 0x84C0, TEXTURE1: 0x84C1, TEXTURE2: 0x84C2, TEXTURE3: 0x84C3,
        TEXTURE_MAG_FILTER: 0x2800, TEXTURE_MIN_FILTER: 0x2801, TEXTURE_WRAP_S: 0x2802, TEXTURE_WRAP_T: 0x2803,
        NEAREST: 0x2600, LINEAR: 0x2601, REPEAT: 0x2901, CLAMP_TO_EDGE: 0x812F, MIRRORED_REPEAT: 0x8370,
        RGB: 0x1907, RGBA: 0x1908, ALPHA: 0x1906, LUMINANCE: 0x1909,
        UNSIGNED_BYTE: 0x1401, UNSIGNED_SHORT: 0x1403, UNSIGNED_INT: 0x1405,
        FRAMEBUFFER: 0x8D40, READ_FRAMEBUFFER: 0x8CA8, DRAW_FRAMEBUFFER: 0x8CA9,
        RENDERBUFFER: 0x8D41, COLOR_ATTACHMENT0: 0x8CE0, DEPTH_ATTACHMENT: 0x8D00,
        FRAMEBUFFER_COMPLETE: 0x8CD5,
        FRAMEBUFFER_INCOMPLETE_ATTACHMENT: 0x8CD6,
        FRAMEBUFFER_INCOMPLETE_MISSING_ATTACHMENT: 0x8CD7,
        createTexture: () => ({ __glId: _gid++ }),
        activeTexture: (u) => __aib_webgl_op(id, 'activeTexture', u | 0),
        bindTexture: (tgt, tex) => __aib_webgl_op(id, 'bindTexture', tex ? (tex.__glId || 0) : 0),
        deleteTexture: (tex) => __aib_webgl_op(id, 'deleteTexture', tex ? (tex.__glId || 0) : 0),
        texParameteri: (tgt, p, v) => __aib_webgl_op(id, 'texParameteri', p | 0, v | 0),
        texImage2D(tgt, level, internalFmt, w, h, border, fmt, type, pixels) {
          if (pixels && pixels.byteLength != null) __aib_webgl_op(id, 'texImage2D', w | 0, h | 0, fmt | 0, pixels);
          else __aib_webgl_op(id, 'texImage2D', w | 0, h | 0, fmt | 0, null);
        },
        createFramebuffer: () => ({ __glId: _gid++ }),
        bindFramebuffer: (tgt, fb) => __aib_webgl_op(id, 'bindFramebuffer', tgt | 0, fb ? (fb.__glId || 0) : 0),
        framebufferTexture2D: (tgt, att, textgt, tex, lvl) =>
          __aib_webgl_op(id, 'framebufferTexture2D', tgt | 0, att | 0, textgt | 0, tex ? (tex.__glId || 0) : 0, lvl | 0),
        deleteFramebuffer: (fb) => __aib_webgl_op(id, 'deleteFramebuffer', fb ? (fb.__glId || 0) : 0),
        createRenderbuffer: () => ({ __glId: _gid++ }),
        checkFramebufferStatus: (tgt) => __aib_webgl_query(id, 'framebufferStatus', (tgt | 0) || 0x8D40) >>> 0,
        getUniformLocation: (pr, name) => { const loc = { __glId: _gid++, name: String(name) }; _uniNames.set(loc, String(name)); return loc; },
        uniform1f: (loc, x) => { const n = _uniNames.get(loc) || ''; __aib_webgl_op(id, 'uniform', n, String(x)); __aib_webgl_op(id, 'uniformFloats', n, [+x || 0]); },
        uniform1i: (loc, x) => { const n = _uniNames.get(loc) || ''; __aib_webgl_op(id, 'uniform', n, String(x)); __aib_webgl_op(id, 'uniformInt', n, x | 0); },
        uniform1fv: (loc, v) => { const n = _uniNames.get(loc) || ''; if (v && v.length >= 1) __aib_webgl_op(id, 'uniformFloats', n, Array.prototype.slice.call(v, 0, 1)); },
        uniform2f: (loc, x, y) => { const n = _uniNames.get(loc) || ''; __aib_webgl_op(id, 'uniform', n, x + ',' + y); __aib_webgl_op(id, 'uniformFloats', n, [+x || 0, +y || 0]); },
        uniform2fv: (loc, v) => { const n = _uniNames.get(loc) || ''; if (v && v.length >= 2) __aib_webgl_op(id, 'uniformFloats', n, Array.prototype.slice.call(v, 0, 2)); },
        uniform3f: (loc, x, y, z) => { const n = _uniNames.get(loc) || ''; __aib_webgl_op(id, 'uniform', n, x + ',' + y + ',' + z); __aib_webgl_op(id, 'uniformFloats', n, [+x || 0, +y || 0, +z || 0]); },
        uniform3fv: (loc, v) => { const n = _uniNames.get(loc) || ''; if (v && v.length >= 3) __aib_webgl_op(id, 'uniformFloats', n, Array.prototype.slice.call(v, 0, 3)); },
        uniform4f: (loc, x, y, z, w) => { const n = _uniNames.get(loc) || ''; __aib_webgl_op(id, 'uniform', n, x + ',' + y + ',' + z + ',' + w); __aib_webgl_op(id, 'uniformFloats', n, [+x || 0, +y || 0, +z || 0, +w || 0]); },
        uniform4fv: (loc, v) => { const n = _uniNames.get(loc) || ''; if (v && v.length >= 4) __aib_webgl_op(id, 'uniformFloats', n, Array.prototype.slice.call(v, 0, 4)); },
        uniformMatrix2fv: (loc, tr, v) => { const n = _uniNames.get(loc) || ''; if (v && v.length >= 4) __aib_webgl_op(id, 'uniformFloats', n, Array.prototype.slice.call(v, 0, 4)); },
        uniformMatrix3fv: (loc, tr, v) => { const n = _uniNames.get(loc) || ''; if (v && v.length >= 9) __aib_webgl_op(id, 'uniformFloats', n, Array.prototype.slice.call(v, 0, 9)); },
        uniformMatrix4fv: (loc, tr, v) => {
          const n = _uniNames.get(loc) || '';
          __aib_webgl_op(id, 'uniform', n, 'mat4(' + (v ? v.length : 0) + ')');
          if (v && v.length >= 16) __aib_webgl_op(id, 'uniformFloats', n, Array.prototype.slice.call(v, 0, 16));
        },
        getAttribLocation: (pr, name) => __aib_webgl_query(id, 'attribLoc', pr ? (pr.__glId || 0) : 0, String(name || '')) | 0,
        viewport: (x, y, w, h) => __aib_webgl_op(id, 'viewport', x | 0, y | 0, w | 0, h | 0),
        clearColor: (r, g2, b, a) => __aib_webgl_op(id, 'clearColor', +r || 0, +g2 || 0, +b || 0, a == null ? 1 : +a),
        clear: (mask) => __aib_webgl_op(id, 'clear', mask | 0),
        drawArrays: (mode, first, count) => __aib_webgl_op(id, 'drawArrays', _glModeName(mode), first | 0, count | 0),
        drawElements: (mode, count, type, offset) => __aib_webgl_op(id, 'drawElements', _glModeName(mode), count | 0, type | 0, offset | 0),
        readPixels(x, y, w, h, fmt, type, pixels) {
          const ab = __aib_webgl_read_pixels(id, x | 0, y | 0, w | 0, h | 0);
          if (pixels && pixels.set) pixels.set(new Uint8Array(ab).subarray(0, pixels.length));
        }
      };
      const noop = () => {};
      return new Proxy(glBase, {
        get(target, prop) { return (prop in target) ? target[prop] : noop; },
        set(target, prop, value) { target[prop] = value; return true; }
      });
    }
    let _fill = '#000000', _fillGrad = null, _stroke = '#000000', _lw = 1, _alpha = 1, _font = '10px sans-serif', _fontPx = 10, _fontFam = '', _fontVar = '', _dirty = true, _dash = [];
    const _sync = () => {
      if (_dirty) {
        __aib_canvas_2d(id, 'style', String(_fill), String(_stroke), +_lw || 1, +_alpha, _fontPx, _fontFam, _fontVar);
        if (_fillGrad && _fillGrad._stops && _fillGrad._stops.length > 0) {
          __aib_canvas_2d(id, 'setGradient', !!_fillGrad._radial, _fillGrad._x0, _fillGrad._y0, _fillGrad._r0,
                          _fillGrad._x1, _fillGrad._y1, _fillGrad._r1, _fillGrad._stops);
        } else {
          __aib_canvas_2d(id, 'clearGradient');
        }
        _dirty = false;
      }
    };
    const _replayPath = (p) => {
      __aib_canvas_2d(id, 'beginPath');
      for (const op of p._ops) __aib_canvas_2d(id, ...op);
    };
    const _mkGrad = (radial, x0, y0, r0, x1, y1, r1) => ({
      _radial: radial, _x0: +x0 || 0, _y0: +y0 || 0, _r0: +r0 || 0,
      _x1: +x1 || 0, _y1: +y1 || 0, _r1: +r1 || 0, _stops: [],
      addColorStop(off, col) {
        this._stops.push([Math.max(0, Math.min(1, +off || 0)), String(col || '#000000')]);
        this._stops.sort((a, b) => a[0] - b[0]);
      }
    });
    const ctx2d = {
      canvas,
      textAlign: 'start',
      textBaseline: 'alphabetic',
      get fillStyle() { return _fillGrad || _fill; },
      set fillStyle(v) {
        if (v && typeof v === 'object' && Array.isArray(v._stops)) { _fillGrad = v; _fill = '#000000'; }
        else { _fillGrad = null; _fill = (v && typeof v === 'object') ? '#000000' : String(v); }
        _dirty = true;
      },
      get strokeStyle() { return _stroke; },
      set strokeStyle(v) { _stroke = (v && typeof v === 'object') ? '#000000' : String(v); _dirty = true; },
      get lineWidth() { return _lw; },
      set lineWidth(v) { _lw = +v || 1; _dirty = true; },
      get globalAlpha() { return _alpha; },
      set globalAlpha(v) { _alpha = Math.max(0, Math.min(1, +v)); _dirty = true; },
      get font() { return _font; },
      set font(v) {
        _font = String(v || '10px sans-serif');
        const m = /(\d+(?:\.\d+)?)px\s*(.*)/i.exec(_font);
        _fontPx = m ? parseFloat(m[1]) : 10;
        _fontFam = (m && m[2]) ? m[2].trim() : '';
        _dirty = true;
      },
      get fontVariationSettings() { return _fontVar || 'normal'; },
      set fontVariationSettings(v) {
        _fontVar = String(v == null ? '' : v);
        _dirty = true;
      },
      clearRect(x, y, w, h) { __aib_canvas_2d(id, 'clearRect', +x || 0, +y || 0, +w || 0, +h || 0); },
      fillRect(x, y, w, h) { _sync(); __aib_canvas_2d(id, 'fillRect', +x || 0, +y || 0, +w || 0, +h || 0); },
      strokeRect(x, y, w, h) { _sync(); __aib_canvas_2d(id, 'strokeRect', +x || 0, +y || 0, +w || 0, +h || 0); },
      fillText(txt, x, y) { _sync(); __aib_canvas_2d(id, 'fillText', String(txt == null ? '' : txt), +x || 0, +y || 0); },
      strokeText(txt, x, y) { _sync(); __aib_canvas_2d(id, 'strokeText', String(txt == null ? '' : txt), +x || 0, +y || 0); },
      measureText(txt) {
        _sync();
        const s = String(txt == null ? '' : txt);
        const w = __aib_font_measure(id, s);
        return { width: w, actualBoundingBoxAscent: _fontPx * 0.8, actualBoundingBoxDescent: _fontPx * 0.2 };
      },
      beginPath() { __aib_canvas_2d(id, 'beginPath'); },
      moveTo(x, y) { __aib_canvas_2d(id, 'moveTo', +x || 0, +y || 0); },
      lineTo(x, y) { __aib_canvas_2d(id, 'lineTo', +x || 0, +y || 0); },
      rect(x, y, w, h) { __aib_canvas_2d(id, 'rect', +x || 0, +y || 0, +w || 0, +h || 0); },
      roundRect(x, y, w, h, r) {
        const rv = Array.isArray(r) ? (+r[0] || 0) : (+r || 0);
        __aib_canvas_2d(id, 'roundRect', +x || 0, +y || 0, +w || 0, +h || 0, rv);
      },
      arc(x, y, r, s, e, ccw) { __aib_canvas_2d(id, 'arc', +x || 0, +y || 0, +r || 0, +s || 0, +e || 0, !!ccw); },
      ellipse(cx, cy, rx, ry, rot, s, e, ccw) {
        __aib_canvas_2d(id, 'ellipse', +cx || 0, +cy || 0, +rx || 0, +ry || 0, +rot || 0, +s || 0, +e || 0, !!ccw);
      },
      quadraticCurveTo(cpx, cpy, x, y) { __aib_canvas_2d(id, 'quadraticCurveTo', +cpx || 0, +cpy || 0, +x || 0, +y || 0); },
      bezierCurveTo(a, b, c, d, x, y) { __aib_canvas_2d(id, 'bezierCurveTo', +a || 0, +b || 0, +c || 0, +d || 0, +x || 0, +y || 0); },
      closePath() { __aib_canvas_2d(id, 'closePath'); },
      fill(p) { _sync(); if (p && p._ops) _replayPath(p); __aib_canvas_2d(id, 'fill'); },
      stroke(p) { _sync(); if (p && p._ops) _replayPath(p); __aib_canvas_2d(id, 'stroke'); },
      save() { _sync(); __aib_canvas_2d(id, 'save'); },
      restore() { __aib_canvas_2d(id, 'restore'); _dirty = false; },
      translate(tx, ty) { __aib_canvas_2d(id, 'translate', +tx || 0, +ty || 0); },
      scale(sx, sy) { __aib_canvas_2d(id, 'scale', +sx || 1, +sy || 1); },
      rotate(a) { __aib_canvas_2d(id, 'rotate', +a || 0); },
      setTransform(a, b, c, d, e, f) { __aib_canvas_2d(id, 'setTransform', +a || 1, +b || 0, +c || 0, +d || 1, +e || 0, +f || 0); },
      resetTransform() { __aib_canvas_2d(id, 'resetTransform'); },
      setLineDash(arr) { _dash = Array.isArray(arr) ? arr.slice() : []; },
      getLineDash() { return _dash.slice(); },
      createLinearGradient: (x0, y0, x1, y1) => _mkGrad(false, x0, y0, 0, x1, y1, 0),
      createRadialGradient: (x0, y0, r0, x1, y1, r1) => _mkGrad(true, x0, y0, r0, x1, y1, r1),
      createConicGradient: (a, x, y) => _mkGrad(false, x, y, 0, x + Math.cos(a) * 100, y + Math.sin(a) * 100, 0),
      createPattern: () => ({}),
      createImageData(w, h) { return new ImageData(w, h); },
      getImageData(x, y, w, h) {
        const iw = Math.max(1, w | 0), ih = Math.max(1, h | 0);
        const ab = __aib_canvas_get_image_data(id, x | 0, y | 0, iw, ih);
        return new ImageData(new Uint8ClampedArray(ab), iw, ih);
      },
      putImageData(imgData, dx, dy) {
        if (imgData && imgData.data) {
          __aib_canvas_put_image_data(id, dx | 0, dy | 0, imgData.width | 0, imgData.height | 0, imgData.data);
        }
      },
      drawImage(src, dx, dy, dw, dh) {
        if (src && src.__id) {
          const sw = src.width || 1, sh = src.height || 1;
          const ab = __aib_canvas_get_image_data(src.__id, 0, 0, sw, sh);
          __aib_canvas_put_image_data(id, dx | 0, dy | 0, sw, sh, new Uint8ClampedArray(ab));
        } else if (src && src.data && src.width && src.height) {
          __aib_canvas_put_image_data(id, dx | 0, dy | 0, src.width | 0, src.height | 0, src.data);
        } else if (src && typeof src.src === 'string' && src.src.startsWith('data:')) {
          __aib_canvas_2d(id, 'drawDataUrl', src.src, +dx || 0, +dy || 0, +dw || 0, +dh || 0);
        }
      }
    };
    const noop = () => {};
    return new Proxy(ctx2d, {
      get(target, prop) { return (prop in target) ? target[prop] : noop; },
      set(target, prop, value) { target[prop] = value; return true; }
    });
  };
  class OffscreenCanvas {
    constructor(w, h) {
      this.__id = __aib_canvas_offscreen_id();
      this._w = Math.max(1, w | 0 || 300);
      this._h = Math.max(1, h | 0 || 150);
    }
    get width() { return this._w; }
    set width(v) { this._w = Math.max(1, v | 0); __aib_canvas_resize(this.__id, this._w, this._h); }
    get height() { return this._h; }
    set height(v) { this._h = Math.max(1, v | 0); __aib_canvas_resize(this.__id, this._w, this._h); }
    getContext(type, opts) {
      if (!this._ctx || this._ctxType !== type) {
        this._ctxType = type;
        this._ctx = g.__aib_rt.createCanvasCtx(this, type, opts);
      }
      return this._ctx;
    }
    convertToBlob(opts) {
      __aib_canvas_init(this.__id, this._w, this._h, this._ctxType || '2d');
      const ab = __aib_canvas_to_png_bytes(this.__id);
      g.__aib_load_ext(4);
      return Promise.resolve(new g.Blob([new Uint8Array(ab)], { type: (opts && opts.type) || 'image/png' }));
    }
  }
  // Deterministic pure-JS Web Audio Pseudo-DSP (Oscillator, Gain, BiquadFilter, Analyser DFT, OfflineAudioContext)
  class AudioBuffer {
    constructor(opts) {
      this.numberOfChannels = Math.max(1, (opts && opts.numberOfChannels) | 0 || 1);
      this.length = Math.max(1, (opts && opts.length) | 0 || 1);
      this.sampleRate = (opts && +opts.sampleRate) || 44100;
      this.duration = this.length / this.sampleRate;
      this._ch = [];
      for (let i = 0; i < this.numberOfChannels; i++) this._ch.push(new Float32Array(this.length));
    }
    getChannelData(c) { return this._ch[c | 0] || this._ch[0]; }
    copyFromChannel(dst, c, start) { dst.set(this.getChannelData(c).subarray(start | 0, (start | 0) + dst.length)); }
    copyToChannel(src, c, start) { this.getChannelData(c).set(src, start | 0); }
  }
  class AudioParam {
    constructor(v) { this.value = v; }
    setValueAtTime(v) { this.value = +v; return this; }
    linearRampToValueAtTime(v) { this.value = +v; return this; }
    exponentialRampToValueAtTime(v) { this.value = +v; return this; }
    cancelScheduledValues() { return this; }
  }
  class AudioNode {
    constructor(ctx) { this.context = ctx; this._out = []; this._in = []; }
    connect(dest) {
      if (dest && this._out.indexOf(dest) < 0) { this._out.push(dest); if (dest._in) dest._in.push(this); }
      return dest;
    }
    disconnect(dest) {
      if (!dest) { this._out = []; return; }
      const i = this._out.indexOf(dest); if (i >= 0) this._out.splice(i, 1);
    }
  }
  class OscillatorNode extends AudioNode {
    constructor(ctx) {
      super(ctx); this.type = 'sine'; this.frequency = new AudioParam(440);
      this.detune = new AudioParam(0); this._t0 = 0; this._t1 = Infinity;
    }
    start(t) { this._t0 = +t || 0; if (this.context && this.context._sources) this.context._sources.push(this); }
    stop(t) { this._t1 = t == null ? Infinity : +t; }
    _renderAt(t) {
      if (t < this._t0 || t >= this._t1) return 0;
      const f = this.frequency.value * Math.pow(2, this.detune.value / 1200);
      const ph = ((t - this._t0) * f) % 1;
      const p = ph < 0 ? ph + 1 : ph;
      if (this.type === 'square') return p < 0.5 ? 1 : -1;
      if (this.type === 'sawtooth') return 2 * p - 1;
      if (this.type === 'triangle') return 1 - 4 * Math.abs(Math.round(p - 0.25) - (p - 0.25));
      return Math.sin(2 * Math.PI * p);
    }
  }
  class GainNode extends AudioNode {
    constructor(ctx) { super(ctx); this.gain = new AudioParam(1); }
    _apply(x) { return x * this.gain.value; }
  }
  class BiquadFilterNode extends AudioNode {
    constructor(ctx) {
      super(ctx); this.type = 'lowpass'; this.frequency = new AudioParam(350);
      this.Q = new AudioParam(1); this.gain = new AudioParam(0); this._prev = 0;
    }
    _apply(x) {
      const sr = (this.context && this.context.sampleRate) || 44100;
      const a = Math.min(1, Math.max(0.01, (2 * Math.PI * this.frequency.value) / sr));
      if (this.type === 'highpass') { const y = x - this._prev; this._prev += a * (x - this._prev); return y; }
      this._prev += a * (x - this._prev);
      return this._prev;
    }
  }
  class AnalyserNode extends AudioNode {
    constructor(ctx) {
      super(ctx); this.fftSize = 256; this.minDecibels = -100; this.maxDecibels = -30;
      this.smoothingTimeConstant = 0; this._buf = new Float32Array(1024);
    }
    get frequencyBinCount() { return this.fftSize >> 1; }
    _capture(buf, len) {
      const n = Math.min(len, this._buf.length);
      for (let i = 0; i < n; i++) this._buf[i] = buf[i];
      this._capLen = n;
    }
    getFloatTimeDomainData(arr) {
      for (let i = 0; i < arr.length; i++) arr[i] = i < (this._capLen || 0) ? this._buf[i] : 0;
    }
    getByteFrequencyData(arr) {
      const N = Math.min(this.fftSize, 256, this._capLen || this.fftSize);
      const bins = Math.min(arr.length, N >> 1);
      for (let k = 0; k < bins; k++) {
        let re = 0, im = 0;
        const w = (2 * Math.PI * k) / N;
        for (let n = 0; n < N; n++) {
          const x = n < (this._capLen || 0) ? this._buf[n] : 0;
          re += x * Math.cos(w * n);
          im -= x * Math.sin(w * n);
        }
        const mag = Math.sqrt(re * re + im * im) / (N * 0.5);
        const db = mag > 1e-6 ? 20 * Math.log10(mag) : this.minDecibels;
        const norm = (db - this.minDecibels) / Math.max(1, this.maxDecibels - this.minDecibels);
        arr[k] = Math.max(0, Math.min(255, Math.round(norm * 255)));
      }
    }
  }
  class BaseAudioContext {
    constructor(sr) {
      this.sampleRate = sr || 44100; this.currentTime = 0; this.state = 'running';
      this._sources = []; this._analysers = [];
      this.destination = new AudioNode(this);
    }
    createOscillator() { return new OscillatorNode(this); }
    createGain() { return new GainNode(this); }
    createBiquadFilter() { return new BiquadFilterNode(this); }
    createAnalyser() { const a = new AnalyserNode(this); this._analysers.push(a); return a; }
    createBuffer(ch, len, sr) { return new AudioBuffer({ numberOfChannels: ch, length: len, sampleRate: sr }); }
    resume() { this.state = 'running'; return Promise.resolve(); }
    suspend() { this.state = 'suspended'; return Promise.resolve(); }
    close() { this.state = 'closed'; return Promise.resolve(); }
  }
  class AudioContext extends BaseAudioContext {
    constructor(opts) { super((opts && opts.sampleRate) || 44100); }
  }
  class OfflineAudioContext extends BaseAudioContext {
    constructor(ch, len, sr) {
      super(sr || 44100);
      this._chCount = Math.max(1, ch | 0 || 1);
      this._len = Math.max(1, len | 0 || 1);
    }
    startRendering() {
      const buf = new AudioBuffer({ numberOfChannels: this._chCount, length: this._len, sampleRate: this.sampleRate });
      const data = buf.getChannelData(0);
      const evalChain = (node, t) => {
        let v = node._renderAt ? node._renderAt(t) : 0;
        let cur = node._out[0];
        let depth = 0;
        while (cur && depth++ < 8) {
          if (cur._apply) v = cur._apply(v);
          cur = cur._out[0];
        }
        return v;
      };
      for (let i = 0; i < this._len; i++) {
        const t = i / this.sampleRate;
        let sum = 0;
        for (const s of this._sources) sum += evalChain(s, t);
        data[i] = Math.max(-1, Math.min(1, sum));
      }
      for (let c = 1; c < this._chCount; c++) buf.getChannelData(c).set(data);
      for (const a of this._analysers) a._capture(data, this._len);
      return Promise.resolve(buf);
    }
  }
  class MediaStreamTrack extends g.EventTarget {
    constructor(kind, label) {
      super(); this.kind = String(kind || 'audio'); this.label = String(label || '');
      this.id = 'domscape-track-' + Math.random().toString(16).slice(2, 10);
      this.enabled = true; this.muted = false; this.readyState = 'live';
    }
    stop() { this.readyState = 'ended'; this.dispatchEvent(new Event('ended')); }
  }
  class MediaStream extends g.EventTarget {
    constructor(tracks) { super(); this._tracks = Array.isArray(tracks) ? tracks.slice() : []; this.id = 'domscape-stream-' + Math.random().toString(16).slice(2, 10); }
    getTracks() { return this._tracks.slice(); }
    getAudioTracks() { return this._tracks.filter(t => t.kind === 'audio'); }
    getVideoTracks() { return this._tracks.filter(t => t.kind === 'video'); }
    addTrack(t) { if (t) this._tracks.push(t); }
    removeTrack(t) { const i = this._tracks.indexOf(t); if (i >= 0) this._tracks.splice(i, 1); }
  }
  class RTCSessionDescription {
    constructor(init) { this.type = (init && init.type) || ''; this.sdp = (init && init.sdp) || ''; }
    toJSON() { return { type: this.type, sdp: this.sdp }; }
  }
  class RTCIceCandidate {
    constructor(init) {
      this.candidate = (init && init.candidate) || '';
      this.sdpMid = (init && init.sdpMid) || '0';
      this.sdpMLineIndex = (init && init.sdpMLineIndex) || 0;
    }
    toJSON() { return { candidate: this.candidate, sdpMid: this.sdpMid, sdpMLineIndex: this.sdpMLineIndex }; }
  }
  class RTCDataChannel extends g.EventTarget {
    constructor(pc, id, label, proto) {
      super(); this._pc = pc; this._id = id; this.label = String(label || '');
      this.protocol = String(proto || ''); this.readyState = 'connecting';
      this.binaryType = 'arraybuffer';
      this.onopen = null; this.onmessage = null; this.onclose = null; this.onerror = null;
    }
    send(data) {
      if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
        __aib_rtc_send_dc(this._pc._peerId, this._id, data, true);
      } else {
        __aib_rtc_send_dc(this._pc._peerId, this._id, String(data == null ? '' : data), false);
      }
      g.queueMicrotask(() => __aib_rtc_poll());
    }
    close() { this.readyState = 'closed'; __aib_rtc_close_dc(this._pc._peerId, this._id); g.queueMicrotask(() => __aib_rtc_poll()); }
  }
  class RTCPeerConnection extends g.EventTarget {
    constructor(config) {
      super(); this._peerId = __aib_rtc_create(); this._channels = new Map();
      this._tracks = []; this.localDescription = null; this.remoteDescription = null;
      this.iceConnectionState = 'new'; this.connectionState = 'new'; this.signalingState = 'stable';
      this.onicecandidate = null; this.oniceconnectionstatechange = null; this.ondatachannel = null;
      this.config = config || {};
      g.__aib_rt.rtcMap.set(this._peerId, this);
    }
    addTrack(track) { this._tracks.push(track); return { track }; }
    createDataChannel(label, opts) {
      const proto = (opts && opts.protocol) || '';
      const id = __aib_rtc_create_dc(this._peerId, String(label || ''), String(proto));
      const ch = new RTCDataChannel(this, id, label, proto);
      this._channels.set(id, ch);
      g.queueMicrotask(() => __aib_rtc_poll());
      return ch;
    }
    createOffer() {
      const hasAud = this._tracks.some(t => t.kind === 'audio');
      const hasVid = this._tracks.some(t => t.kind === 'video');
      const sdp = __aib_rtc_create_offer(this._peerId, this._channels.size > 0, hasAud, hasVid);
      return Promise.resolve(new RTCSessionDescription({ type: 'offer', sdp }));
    }
    createAnswer() {
      const sdp = __aib_rtc_create_answer(this._peerId);
      return Promise.resolve(new RTCSessionDescription({ type: 'answer', sdp }));
    }
    setLocalDescription(desc) {
      const d = desc instanceof RTCSessionDescription ? desc : new RTCSessionDescription(desc);
      this.localDescription = d;
      this.signalingState = d.type === 'offer' ? 'have-local-offer' : 'stable';
      __aib_rtc_set_local(this._peerId, d.type, d.sdp);
      g.queueMicrotask(() => __aib_rtc_poll());
      return Promise.resolve();
    }
    setRemoteDescription(desc) {
      const d = desc instanceof RTCSessionDescription ? desc : new RTCSessionDescription(desc);
      this.remoteDescription = d;
      this.signalingState = d.type === 'offer' ? 'have-remote-offer' : 'stable';
      __aib_rtc_set_remote(this._peerId, d.type, d.sdp);
      g.queueMicrotask(() => __aib_rtc_poll());
      return Promise.resolve();
    }
    addIceCandidate(cand) {
      const s = cand ? (typeof cand === 'string' ? cand : (cand.candidate || '')) : '';
      __aib_rtc_add_ice(this._peerId, s);
      return Promise.resolve();
    }
    close() {
      this.iceConnectionState = 'closed'; this.connectionState = 'closed'; this.signalingState = 'closed';
      __aib_rtc_close(this._peerId);
      g.__aib_rt.rtcMap.delete(this._peerId);
    }
  }
  // Native zlib CompressionStream & DecompressionStream + Mega-App Editor/Layout APIs
  function _mkZlibStream(fmt, compress) {
    const chunks = [];
    return new TransformStream({
      transform(chunk) { chunks.push(g.__aib_rt.bytes(chunk)); },
      async flush(c) {
        const all = await new g.Blob(chunks).bytes();
        const out = new Uint8Array(compress ? __aib_zlib_compress(fmt, all) : __aib_zlib_decompress(fmt, all));
        if (out.length) c.enqueue(out);
      }
    });
  }
  class CompressionStream {
    constructor(fmt) { const s = _mkZlibStream(String(fmt || 'gzip'), true); this.readable = s.readable; this.writable = s.writable; }
  }
  class DecompressionStream {
    constructor(fmt) { const s = _mkZlibStream(String(fmt || 'gzip'), false); this.readable = s.readable; this.writable = s.writable; }
  }
  class Range {
    constructor() { this.startContainer = g.document.body; this.startOffset = 0; this.endContainer = g.document.body; this.endOffset = 0; this.collapsed = true; }
    setStart(n, o) { this.startContainer = n; this.startOffset = o | 0; this.collapsed = (this.startContainer === this.endContainer && this.startOffset === this.endOffset); }
    setEnd(n, o) { this.endContainer = n; this.endOffset = o | 0; this.collapsed = (this.startContainer === this.endContainer && this.startOffset === this.endOffset); }
    selectNode(n) { this.startContainer = n; this.startOffset = 0; this.endContainer = n; this.endOffset = 1; this.collapsed = false; }
    selectNodeContents(n) { this.startContainer = n; this.startOffset = 0; this.endContainer = n; this.endOffset = (n && n.childNodes ? n.childNodes.length : 0); this.collapsed = false; }
    collapse(toStart) { if (toStart) { this.endContainer = this.startContainer; this.endOffset = this.startOffset; } else { this.startContainer = this.endContainer; this.startOffset = this.endOffset; } this.collapsed = true; }
    cloneRange() { const r = new Range(); r.startContainer = this.startContainer; r.startOffset = this.startOffset; r.endContainer = this.endContainer; r.endOffset = this.endOffset; r.collapsed = this.collapsed; return r; }
    createContextualFragment(html) { return g.__aib_rt.dom._markScripts(g.__aib_rt._wrap(__aib_parse_fragment(String(html)))); }
    extractContents() { return g.document.createDocumentFragment(); }
    deleteContents() { if (this.startContainer && this.startContainer === this.endContainer && this.startContainer.textContent != null) { const t = this.startContainer.textContent; this.startContainer.textContent = t.slice(0, this.startOffset) + t.slice(this.endOffset); } this.collapse(true); }
    insertNode(n) { if (this.startContainer && this.startContainer.appendChild && n) this.startContainer.appendChild(n); }
    getBoundingClientRect() { return (this.startContainer && this.startContainer.getBoundingClientRect) ? this.startContainer.getBoundingClientRect() : { x: 0, y: 0, left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 }; }
    toString() {
      if (this.startContainer && this.startContainer.textContent != null) {
        const s = String(this.startContainer.textContent);
        if (this.startContainer.nodeType === 3 && this.endContainer === this.startContainer && this.endOffset > this.startOffset) {
          return s.slice(this.startOffset, this.endOffset);
        }
        return s;
      }
      return '';
    }
  }
  class Selection {
    constructor() { this._ranges = []; }
    get rangeCount() { return this._ranges.length; }
    get anchorNode() { return this._ranges.length ? this._ranges[0].startContainer : null; }
    get focusNode() { return this._ranges.length ? this._ranges[0].endContainer : null; }
    get isCollapsed() { return !this._ranges.length || this._ranges[0].collapsed; }
    addRange(r) { if (r) this._ranges.push(r); }
    removeAllRanges() { this._ranges = []; }
    getRangeAt(i) { return this._ranges[i | 0] || null; }
    toString() { return this._ranges.map(r => r.toString()).join(''); }
  }
  class DataTransfer {
    constructor() { this._d = new Map(); this.types = []; this.files = []; }
    setData(k, v) { this._d.set(String(k), String(v)); this.types = [...this._d.keys()]; }
    getData(k) { return this._d.get(String(k)) || ''; }
    clearData() { this._d.clear(); this.types = []; }
  }
  class ClipboardEvent extends g.Event { constructor(t, init) { super(t, init); this.clipboardData = (init && init.clipboardData) || new DataTransfer(); } }
  class DragEvent extends g.Event { constructor(t, init) { super(t, init); this.dataTransfer = (init && init.dataTransfer) || new DataTransfer(); } }
  class TouchEvent extends g.Event { constructor(t, init) { super(t, init); this.touches = (init && init.touches) || []; this.changedTouches = (init && init.changedTouches) || []; } }
  class DOMRect {
    constructor(x = 0, y = 0, w = 0, h = 0) { this.x = x; this.y = y; this.width = w; this.height = h; this.left = x; this.top = y; this.right = x + w; this.bottom = y + h; }
    toJSON() { return { x: this.x, y: this.y, width: this.width, height: this.height, left: this.left, top: this.top, right: this.right, bottom: this.bottom }; }
  }
  class DOMMatrix {
    constructor(init) {
      if (Array.isArray(init) && init.length >= 6) { [this.a, this.b, this.c, this.d, this.e, this.f] = init; }
      else { this.a = 1; this.b = 0; this.c = 0; this.d = 1; this.e = 0; this.f = 0; }
    }
    multiply(m) { return new DOMMatrix([this.a * m.a + this.c * m.b, this.b * m.a + this.d * m.b, this.a * m.c + this.c * m.d, this.b * m.c + this.d * m.d, this.a * m.e + this.c * m.f + this.e, this.b * m.e + this.d * m.f + this.f]); }
    translate(tx, ty = 0) { return this.multiply(new DOMMatrix([1, 0, 0, 1, tx, ty])); }
    scale(sx, sy = sx) { return this.multiply(new DOMMatrix([sx, 0, 0, sy, 0, 0])); }
    rotate(deg) { const r = (deg * Math.PI) / 180, c = Math.cos(r), s = Math.sin(r); return this.multiply(new DOMMatrix([c, s, -s, c, 0, 0])); }
    invertSelf() { const det = this.a * this.d - this.b * this.c; if (Math.abs(det) > 1e-12) { const { a, b, c, d, e, f } = this; this.a = d / det; this.b = -b / det; this.c = -c / det; this.d = a / det; this.e = (c * f - d * e) / det; this.f = (b * e - a * f) / det; } return this; }
    transformPoint(pt) { const x = pt.x || 0, y = pt.y || 0; return { x: this.a * x + this.c * y + this.e, y: this.b * x + this.d * y + this.f, z: 0, w: 1 }; }
  }
  class URLPattern {
    constructor(init) { this._pat = typeof init === 'string' ? init : (init && init.pathname) || '*'; this._re = new RegExp('^' + this._pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$'); }
    test(u) { return this._re.test(String(u || '')); }
    exec(u) { return this.test(u) ? { inputs: [String(u || '')] } : null; }
  }
  g.__aib_install_props({ WebAssembly, indexedDB, IDBKeyRange, ReadableStream, WritableStream, TransformStream, TextDecoderStream, TextEncoderStream, CompressionStream, DecompressionStream, caches, PerformanceObserver, ImageData, Path2D, OffscreenCanvas, AudioContext, webkitAudioContext: AudioContext, OfflineAudioContext, AudioBuffer, OscillatorNode, GainNode, AnalyserNode, BiquadFilterNode, RTCPeerConnection, RTCSessionDescription, RTCIceCandidate, RTCDataChannel, MediaStream, MediaStreamTrack, Selection, Range, ClipboardEvent, DataTransfer, DragEvent, TouchEvent, DOMMatrix, DOMRect, URLPattern });
})(globalThis);
)JS";

// Group 6: node walking, detached documents and the interface names pages only test for
static const char* kBootstrapCompatJs = R"JS(
(function(g) {
  const _rt = g.__aib_rt, _dom = _rt.dom, _out = {};
  const _test = (w, n) => {
    if (!((w.whatToShow >>> 0) & (1 << (n.nodeType - 1)))) return 3;
    const f = w.filter;
    return f ? +(typeof f === 'function' ? f(n) : f.acceptNode(n)) : 1;
  };
  class TreeWalker {
    constructor(root, show, filter) { this.root = root; this.whatToShow = show == null ? 0xFFFFFFFF : show; this.filter = filter || null; this.currentNode = root; }
    nextNode() {
      let n = this.currentNode, r = 1;
      for (;;) {
        while (r !== 2 && n.firstChild) { n = n.firstChild; r = _test(this, n); if (r === 1) return this.currentNode = n; }
        let t = n, s = null;
        while (t) { if (t === this.root) return null; if ((s = t.nextSibling)) break; t = t.parentNode; }
        if (!s) return null;
        n = s; r = _test(this, n);
        if (r === 1) return this.currentNode = n;
      }
    }
    previousNode() {
      let n = this.currentNode;
      while (n && n !== this.root) {
        for (let s = n.previousSibling; s; s = n.previousSibling) {
          n = s; let r = _test(this, n);
          while (r !== 2 && n.lastChild) { n = n.lastChild; r = _test(this, n); }
          if (r === 1) return this.currentNode = n;
        }
        n = n.parentNode;
        if (n && _test(this, n) === 1) return this.currentNode = n;
      }
      return null;
    }
    _go(n, step) { for (; n; n = n[step]) if (_test(this, n) === 1) return this.currentNode = n; return null; }
    firstChild() { return this._go(this.currentNode.firstChild, 'nextSibling'); }
    lastChild() { return this._go(this.currentNode.lastChild, 'previousSibling'); }
    nextSibling() { return this.currentNode === this.root ? null : this._go(this.currentNode.nextSibling, 'nextSibling'); }
    previousSibling() { return this.currentNode === this.root ? null : this._go(this.currentNode.previousSibling, 'previousSibling'); }
    parentNode() { for (let n = this.currentNode; n && n !== this.root;) { n = n.parentNode; if (n && _test(this, n) === 1) return this.currentNode = n; } return null; }
  }
  class NodeIterator {
    constructor(root, show, filter) { this.root = root; this.whatToShow = show == null ? 0xFFFFFFFF : show; this.filter = filter || null; this.referenceNode = root; this._before = null; this._started = false; }
    nextNode() {
      let n = this.referenceNode;
      // Sanitizers remove the node they were just given: carry on from the one before it.
      if (this._started && n !== this.root && !this.root.contains(n)) n = this._before || this.root;
      for (;;) {
        let next = null;
        if (!this._started) { this._started = true; next = this.root; }
        else if (!(next = n.firstChild)) for (let t = n; t && t !== this.root && !(next = t.nextSibling);) t = t.parentNode;
        if (!next) return null;
        this._before = n; n = this.referenceNode = next;
        if (_test(this, n) === 1) return n;
      }
    }
    detach() {}
  }
  // A document that is not the page: its nodes are never part of the output.
  _dom.makeDoc = (markup, isHtml, title) => {
    const d = g.document, frag = _rt._wrap(__aib_parse_fragment(markup));
    let root = isHtml ? null : frag.firstElementChild;
    if (!root) {
      root = d.createElement('html');
      root.appendChild(d.createElement('head')); root.appendChild(d.createElement('body'));
      root.lastChild.appendChild(frag);
      if (title != null) { const t = d.createElement('title'); t.textContent = title; root.firstChild.appendChild(t); }
    }
    const val = (value) => ({ value, writable: true, configurable: true });
    const on = (m) => val((...a) => root[m](...a));
    return Object.create(d, {
      __separate: val(true), documentElement: val(root), head: val(isHtml ? root.firstChild : null), body: val(isHtml ? root.lastChild : null),
      defaultView: val(null), location: val(null), cookie: val(''), currentScript: val(null), readyState: val('complete'),
      title: { get() { const t = root.querySelector('title'); return t ? t.textContent : ''; }, set(v) { const t = root.querySelector('title'); if (t) t.textContent = v; } },
      querySelector: on('querySelector'), querySelectorAll: on('querySelectorAll'),
      getElementsByTagName: val((t) => { t = String(t); return root.localName === t.toLowerCase() ? _dom._els([root.__id]) : root.getElementsByTagName(t); }),
      getElementsByClassName: on('getElementsByClassName'),
      getElementById: val((id) => root.querySelector('[id="' + String(id).replace(/["\\]/g, '\\$&') + '"]')),
      contains: val((n) => root.contains(n)),
      write: val((...p) => { root.lastChild.insertAdjacentHTML('beforeend', p.join('')); })
    });
  };
  _dom.implementation = {
    createHTMLDocument: (title) => _dom.makeDoc('', true, title === undefined ? null : String(title)),
    createDocument: (_, name) => _dom.makeDoc(name ? '<' + name + '></' + name + '>' : '<xml></xml>', false),
    createDocumentType: (name) => ({ name, nodeType: 10, nodeName: name, publicId: '', systemId: '' }),
    hasFeature: () => true
  };
  class XMLSerializer { serializeToString(n) { return n.nodeType === 9 ? n.documentElement.outerHTML : (n.outerHTML ?? n.textContent); } }
  function Option(text = '', value, _, selected) {
    const o = g.document.createElement('option'); o.textContent = text;
    if (value !== undefined) o.value = value;
    if (selected) o.selected = true;
    return o;
  }
  function Audio(src) { const a = g.document.createElement('audio'); if (src) a.src = src; return a; }
  Object.assign(_out, { TreeWalker, NodeIterator, XMLSerializer, Option, Audio });

  const _is = (name, test, Base = Object) => { const c = class extends Base {}; Object.defineProperty(c, 'name', { value: name }); Object.defineProperty(c, Symbol.hasInstance, { value: test }); _out[name] = c; };
  const El = Object.getPrototypeOf(g.HTMLDivElement);
  for (const [n, t] of Object.entries({ UList: 'UL', OList: 'OL', LI: 'LI', DList: 'DL', Picture: 'PICTURE', Source: 'SOURCE', Track: 'TRACK', BR: 'BR', HR: 'HR', Title: 'TITLE', Base: 'BASE', FieldSet: 'FIELDSET', Legend: 'LEGEND', OptGroup: 'OPTGROUP', DataList: 'DATALIST', Output: 'OUTPUT', Progress: 'PROGRESS', Meter: 'METER', Details: 'DETAILS', Object: 'OBJECT', Embed: 'EMBED', Map: 'MAP', Area: 'AREA', Pre: 'PRE', Quote: 'BLOCKQUOTE', Time: 'TIME', Menu: 'MENU', TableCaption: 'CAPTION', TableCol: 'COL' })) _is('HTML' + n + 'Element', (o) => !!o && o.tagName === t, El);
  _is('HTMLHeadingElement', (o) => !!o && /^H[1-6]$/.test(o.tagName), El);
  _is('HTMLUnknownElement', () => false, El);
  const _ns = (suffix, tag) => (o) => !!o && o.nodeType === 1 && String(o.namespaceURI).endsWith(suffix) && (!tag || o.localName === tag);
  _is('SVGElement', _ns('/svg'), g.Element); _is('SVGGraphicsElement', _ns('/svg'), g.Element);
  _is('SVGSVGElement', _ns('/svg', 'svg'), g.Element); _is('MathMLElement', _ns('/MathML'), g.Element);
  _is('Window', (o) => o === g); _is('Location', (o) => o === g.location); _is('History', (o) => o === g.history);
  _is('Navigator', (o) => o === g.navigator); _is('Screen', (o) => o === g.screen); _is('Performance', (o) => o === g.performance);
  _is('Storage', (o) => o === g.localStorage || o === g.sessionStorage);
  for (const n of 'UIEvent PopStateEvent HashChangeEvent MessageEvent ErrorEvent ProgressEvent PromiseRejectionEvent StorageEvent TransitionEvent AnimationEvent CloseEvent BeforeUnloadEvent PageTransitionEvent MediaQueryListEvent ToggleEvent'.split(' ')) {
    _out[n] = class extends g.Event { constructor(t, i = {}) { super(t, i); for (const k of Object.keys(i || {})) if (!(k in this)) this[k] = i[k]; } };
  }
  for (const n of 'MediaError FileList XMLHttpRequestUpload MutationRecord IntersectionObserverEntry ResizeObserverEntry PerformanceEntry PerformanceNavigationTiming PerformanceResourceTiming PerformanceMark PerformanceMeasure Crypto CryptoKey SubtleCrypto CSSStyleDeclaration CSSRule CSSStyleRule StyleSheet StyleSheetList DOMTokenList DOMStringMap DOMImplementation CustomElementRegistry MediaQueryList Touch ProcessingInstruction DocumentType CDATASection Animation'.split(' ')) _is(n, () => false);
  Object.assign(_out.IntersectionObserverEntry.prototype, { isIntersecting: false, intersectionRatio: 0 });
  g.__aib_install_props(_out);
})(globalThis);
)JS";

static const char* kBootstrapIntlJs = R"JS(
// English-only Intl. Named time zones are not known, so those times are given in UTC and say so.
(function (g) {
  'use strict';
  const MONTHS = 'January February March April May June July August September October November December'.split(' ');
  const DAYS = 'Sunday Monday Tuesday Wednesday Thursday Friday Saturday'.split(' ');
  const SYMBOLS = { USD: '$', EUR: '€', GBP: '£', INR: '₹', JPY: '¥', CNY: 'CN¥', KRW: '₩', AUD: 'A$', CAD: 'CA$', NZD: 'NZ$', HKD: 'HK$', SGD: 'SGD', BRL: 'R$', MXN: 'MX$', ILS: '₪', VND: '₫', PHP: '₱' };
  const NAMES = { USD: 'US dollars', EUR: 'euros', GBP: 'British pounds', INR: 'Indian rupees', JPY: 'Japanese yen' };
  const UNITS = { kilometer: 'km', meter: 'm', centimeter: 'cm', mile: 'mi', kilogram: 'kg', gram: 'g', pound: 'lb', liter: 'L', celsius: '°C', fahrenheit: '°F', percent: '%', byte: 'byte', kilobyte: 'kB', megabyte: 'MB', gigabyte: 'GB', terabyte: 'TB', second: 'sec', minute: 'min', hour: 'hr', day: 'day', week: 'wk', month: 'mth', year: 'yr', millisecond: 'ms' };
  const localesOf = l => (l == null ? [] : typeof l === 'string' ? [l] : Array.isArray(l) ? l.map(String) : [String(l)]);
  const canon = l => {
    if (!/^[A-Za-z]{2,8}([-_][A-Za-z0-9]{1,8})*$/.test(l)) throw new RangeError('Incorrect locale information provided');
    return l.split(/[-_]/).map((p, i) => (i === 0 ? p.toLowerCase() : p.length === 2 ? p.toUpperCase() : p.length === 4 ? p[0].toUpperCase() + p.slice(1).toLowerCase() : p)).join('-');
  };
  const localeOf = l => { const a = localesOf(l); return a.length ? canon(a[0]) : 'en-US'; };
  const join = parts => parts.map(p => p.value).join('');
  const pad = (n, w = 2) => String(n).padStart(w, '0');
  // Constructors also work without `new`, as in browsers.
  const make = (name, init, proto) => {
    const C = { [name]: function (loc, opts) {
      const o = this instanceof C ? this : Object.create(C.prototype);
      Object.defineProperty(o, '_o', { value: { ...(opts || {}) } });
      Object.defineProperty(o, '_l', { value: localeOf(loc) });
      if (init) init(o, o._o);
      return o;
    } }[name];
    C.supportedLocalesOf = l => localesOf(l).map(canon).filter(x => /^en\b/.test(x));
    Object.defineProperties(C.prototype, Object.getOwnPropertyDescriptors(proto));
    Object.defineProperty(C.prototype, Symbol.toStringTag, { value: 'Intl.' + name, configurable: true });
    return C;
  };
  const bindFormat = o => Object.defineProperty(o, 'format', { value: v => join(o.formatToParts(v)), configurable: true });

  // Digits of a non-negative number as [integer, fraction].
  const digits = (n, o) => {
    if (typeof n === 'bigint') return [String(n), ''];
    let s;
    if (o.maximumSignificantDigits != null || o.minimumSignificantDigits != null) {
      const p = n === 0 ? 0 : Number(n.toPrecision(Math.min(21, o.maximumSignificantDigits || 21)));
      s = p >= 1e21 ? String(BigInt(p)) : p.toFixed(Math.min(100, Math.max(0, (o.maximumSignificantDigits || 21) - 1 - Math.floor(Math.log10(p || 1)))));
      let [i, f = ''] = s.split('.');
      f = f.replace(/0+$/, '');
      const min = (o.minimumSignificantDigits || 1) - i.length;
      return [i, min > 0 ? f.padEnd(min, '0') : f];
    }
    s = n >= 1e21 ? String(BigInt(n)) : n.toFixed(o._max);
    let [i, f = ''] = s.split('.');
    while (f.length > o._min && f.endsWith('0')) f = f.slice(0, -1);
    return [i, f];
  };
  const group = (i, indian) => (indian && i.length > 3 ? i.slice(0, -3).replace(/\B(?=(\d\d)+$)/g, ',') + ',' + i.slice(-3) : i.replace(/\B(?=(\d{3})+$)/g, ','));
  const NumberFormat = make('NumberFormat', (o, p) => {
    const cur = p.style === 'currency';
    if (cur && !p.currency) throw new TypeError('Currency code is required with currency style.');
    if (cur) p.currency = String(p.currency).toUpperCase();
    const def = cur ? (/^(JPY|KRW|VND|CLP)$/.test(p.currency) ? 0 : 2) : 0;
    const compact = p.notation === 'compact';
    const max = p.maximumFractionDigits, min = p.minimumFractionDigits;
    for (const v of [max, min]) if (v != null && !(v >= 0 && v <= 100)) throw new RangeError('fraction digits value is out of range');
    p._min = min != null ? +min : Math.min(compact ? 0 : def, max != null ? +max : 100);
    p._max = max != null ? +max : Math.max(p._min, compact ? 0 : cur ? def : p.style === 'percent' ? 0 : 3);
    p._round = compact && max == null && min == null && p.maximumSignificantDigits == null;
    bindFormat(o);
  }, {
    formatToParts(v) {
      const p = this._o, out = [];
      let n = typeof v === 'bigint' ? v : Number(v);
      const neg = n < 0 || Object.is(n, -0);
      if (neg) n = -n;
      if (p.style === 'percent') n = Number(n) * 100;
      let suffix = '';
      if (p.notation === 'compact' && Number.isFinite(Number(n))) {
        n = Number(n);
        const names = p.compactDisplay === 'long' ? [' thousand', ' million', ' billion', ' trillion'] : ['K', 'M', 'B', 'T'];
        let k = 0;
        const shown = x => (p._round ? (x < 100 ? Number(x.toPrecision(2)) : Math.round(x)) : x);
        while (k < 4 && shown(n) >= 1000) { n /= 1000; k++; }
        n = shown(n);
        if (k) suffix = names[k - 1];
      }
      const num = [];
      if (Number.isNaN(n)) num.push({ type: 'nan', value: 'NaN' });
      else if (n === Infinity) num.push({ type: 'infinity', value: '∞' });
      else {
        let [i, f] = digits(n, p._round ? { ...p, _min: 0, _max: 1 } : p);
        i = i.padStart(p.minimumIntegerDigits || 1, '0');
        const grouped = p.useGrouping === false || p.useGrouping === 'false' || (p.notation === 'compact' && i.length < 5) ? i : group(i, /-IN$/.test(this._l));
        grouped.split(',').forEach((x, k) => { if (k) num.push({ type: 'group', value: ',' }); num.push({ type: 'integer', value: x }); });
        if (f) num.push({ type: 'decimal', value: '.' }, { type: 'fraction', value: f });
      }
      if (suffix) num.push({ type: 'compact', value: suffix });
      const zero = Number(n) === 0, sd = p.signDisplay || 'auto';
      const minus = neg && sd !== 'never' && !(zero && (sd === 'exceptZero' || sd === 'negative'));
      const acct = minus && p.currencySign === 'accounting';
      if (acct) out.push({ type: 'literal', value: '(' });
      else if (minus) out.push({ type: 'minusSign', value: '-' });
      else if (!neg && (sd === 'always' || (sd === 'exceptZero' && !zero))) out.push({ type: 'plusSign', value: '+' });
      if (p.style === 'currency' && p.currencyDisplay !== 'name') {
        let c = p.currencyDisplay === 'code' ? p.currency : SYMBOLS[p.currency] || p.currency;
        if (p.currencyDisplay === 'narrowSymbol' || (p.currency === 'AUD' && /-AU$/.test(this._l)) || (p.currency === 'CAD' && /-CA$/.test(this._l)) || (p.currency === 'NZD' && /-NZ$/.test(this._l))) c = c.replace(/^[A-Z]+(?=[^A-Z])/, '');
        out.push({ type: 'currency', value: c });
        if (/[A-Z]$/.test(c)) out.push({ type: 'literal', value: '\u00a0' });
      }
      out.push(...num);
      if (acct) out.push({ type: 'literal', value: ')' });
      if (p.style === 'percent') out.push({ type: 'percentSign', value: '%' });
      if (p.style === 'currency' && p.currencyDisplay === 'name') out.push({ type: 'literal', value: ' ' }, { type: 'currency', value: NAMES[p.currency] || p.currency });
      if (p.style === 'unit') {
        const u = String(p.unit), one = Number(n) === 1;
        const name = p.unitDisplay === 'long' ? u.replace(/^[a-z]+/, w => (one ? w : w + 's')).replace(/-/g, ' ') : u.split('-per-').map((x, i) => (i && { hour: 'h', second: 's' }[x]) || UNITS[x] || x).join('/');
        if (!/^[%°]/.test(name)) out.push({ type: 'literal', value: ' ' });
        out.push({ type: 'unit', value: name + (p.unitDisplay !== 'long' && !one && /^(day|wk|mth|yr)$/.test(name) ? 's' : '') });
      }
      return out;
    },
    formatRange(a, b) { return this.format(a) + '–' + this.format(b); },
    resolvedOptions() {
      const p = this._o;
      return { locale: this._l, numberingSystem: 'latn', style: p.style || 'decimal', ...(p.currency ? { currency: p.currency, currencyDisplay: p.currencyDisplay || 'symbol' } : {}), minimumIntegerDigits: p.minimumIntegerDigits || 1, minimumFractionDigits: p._min, maximumFractionDigits: p._max, useGrouping: p.useGrouping !== false, notation: p.notation || 'standard', signDisplay: p.signDisplay || 'auto' };
    },
  });

  const isUtc = z => /^(utc|gmt|etc\/(utc|gmt|uct|zulu)|zulu)$/i.test(z);
  const DateTimeFormat = make('DateTimeFormat', (o, p) => {
    if (p.timeZone != null && !/^([A-Za-z_]+(\/[A-Za-z0-9_+-]+)*|[+-]\d\d:?\d\d)$/.test(p.timeZone)) throw new RangeError('Invalid time zone specified: ' + p.timeZone);
    if (p.dateStyle) {
      const s = p.dateStyle;
      if (s === 'full') p.weekday = 'long';
      p.year = s === 'short' ? '2-digit' : 'numeric'; p.month = s === 'short' ? 'numeric' : s === 'medium' ? 'short' : 'long'; p.day = 'numeric';
    }
    if (p.timeStyle) {
      p.hour = 'numeric'; p.minute = '2-digit';
      if (p.timeStyle !== 'short') p.second = '2-digit';
      if (p.timeStyle === 'full' || p.timeStyle === 'long') p.timeZoneName = 'short';
    }
    p._default = p._default || 'date';
    const has = ks => ks.some(k => p[k] != null);
    const date = has(['weekday', 'year', 'month', 'day']), time = has(['hour', 'minute', 'second', 'fractionalSecondDigits', 'dayPeriod']);
    if (!date && !time || (p._need === 'date' && !date) || (p._need === 'time' && !time)) {
      if (p._default !== 'time') p.year = p.month = p.day = 'numeric';
      if (p._default !== 'date') { p.hour = 'numeric'; p.minute = p.second = '2-digit'; }
    }
    p._h12 = p.hour12 != null ? !!p.hour12 : p.hourCycle ? /^h1[12]$/.test(p.hourCycle) : /^en(-(US|CA|AU|IN|NZ|PH))?$/.test(o._l);
    bindFormat(o);
  }, {
    formatToParts(v) {
      const p = this._o, d = v === undefined ? new Date() : new Date(v);
      if (Number.isNaN(d.getTime())) throw new RangeError('Invalid time value');
      const z = p.timeZone, off = z && /^[+-]/.test(z) ? (z[0] === '-' ? -1 : 1) * (+z.slice(1, 3) * 60 + +z.slice(-2)) : 0;
      const t = z == null ? new Date(d.getTime() - d.getTimezoneOffset() * 60000) : new Date(d.getTime() + off * 60000);
      const Y = t.getUTCFullYear(), M = t.getUTCMonth(), D = t.getUTCDate(), h = t.getUTCHours();
      const out = [], lit = value => { if (out.length) out.push({ type: 'literal', value }); };
      const two = (o, n) => (o === '2-digit' ? pad(n % 100) : String(n));
      const F = {
        weekday: () => ({ type: 'weekday', value: p.weekday === 'long' ? DAYS[t.getUTCDay()] : DAYS[t.getUTCDay()].slice(0, p.weekday === 'narrow' ? 1 : 3) }),
        year: () => ({ type: 'year', value: two(p.year, Y) }),
        month: () => ({ type: 'month', value: p.month === 'long' ? MONTHS[M] : p.month === 'short' ? MONTHS[M].slice(0, 3) : p.month === 'narrow' ? MONTHS[M][0] : two(p.month, M + 1) }),
        day: () => ({ type: 'day', value: two(p.day, D) }),
      };
      const text = /^(long|short|narrow)$/.test(p.month || ''), us = /^en(-(US|PH))?$/.test(this._l), iso = /^(en-CA|sv(-|$))/.test(this._l);
      const order = (text ? (us || iso ? ['month', 'day', 'year'] : ['day', 'month', 'year']) : us ? ['month', 'day', 'year'] : iso ? ['year', 'month', 'day'] : ['day', 'month', 'year']).filter(k => p[k] != null);
      if (p.weekday) out.push(F.weekday());
      order.forEach((k, i) => {
        if (i) lit(text ? (order[i - 1] === 'day' && k === 'year' ? ', ' : ' ') : iso ? '-' : '/');
        else lit(', ');
        const part = F[k]();
        if (!us && !iso && !text && order.length === 3 && k !== 'year' && !/-(IN|NZ)$/.test(this._l) || iso && !text && k !== 'year') part.value = part.value.padStart(2, '0');
        out.push(part);
      });
      const time = [];
      if (p.hour != null) {
        const n = p._h12 ? h % 12 || 12 : h;
        time.push({ type: 'hour', value: p.hour === '2-digit' || !p._h12 ? pad(n) : String(n) });
      }
      for (const [k, n] of [['minute', t.getUTCMinutes()], ['second', t.getUTCSeconds()]]) {
        if (p[k] == null) continue;
        if (time.length) time.push({ type: 'literal', value: ':' });
        time.push({ type: k, value: time.length || p[k] === '2-digit' ? pad(n) : String(n) });
      }
      if (p.fractionalSecondDigits) {
        if (time.length) time.push({ type: 'literal', value: '.' });
        time.push({ type: 'fractionalSecond', value: pad(t.getUTCMilliseconds(), 3).slice(0, p.fractionalSecondDigits) });
      }
      if (p.hour != null && p._h12) time.push({ type: 'literal', value: ' ' }, { type: 'dayPeriod', value: h < 12 ? 'AM' : 'PM' });
      const unknown = z != null && !isUtc(z) && !off && !/^[+-]/.test(z);
      if (time.length) { lit(p.dateStyle === 'long' || p.dateStyle === 'full' ? ' at ' : ', '); out.push(...time); }
      if (p.timeZoneName || (unknown && time.length)) {
        const m = z == null ? -d.getTimezoneOffset() : off;
        lit(time.length ? ' ' : ', ');
        out.push({ type: 'timeZoneName', value: m ? 'GMT' + (m < 0 ? '-' : '+') + Math.floor(Math.abs(m) / 60) + (m % 60 ? ':' + pad(Math.abs(m) % 60) : '') : 'UTC' });
      }
      return out;
    },
    formatRange(a, b) { const x = this.format(a), y = this.format(b); return x === y ? x : x + ' – ' + y; },
    formatRangeToParts(a, b) { return [...this.formatToParts(a).map(x => ({ ...x, source: 'startRange' })), { type: 'literal', value: ' – ', source: 'shared' }, ...this.formatToParts(b).map(x => ({ ...x, source: 'endRange' }))]; },
    resolvedOptions() {
      const p = this._o, r = { locale: this._l, calendar: 'gregory', numberingSystem: 'latn', timeZone: p.timeZone || 'UTC' };
      if (p.hour != null) { r.hour12 = p._h12; r.hourCycle = p._h12 ? 'h12' : 'h23'; }
      for (const k of ['weekday', 'year', 'month', 'day', 'hour', 'minute', 'second', 'timeZoneName', 'dateStyle', 'timeStyle']) if (p[k] != null) r[k] = p[k];
      return r;
    },
  });

  const fold = s => (/[^\x00-\x7f]/.test(s) ? s.normalize('NFD').replace(/[\u0300-\u036f]/g, '') : s).toLowerCase();
  const Collator = make('Collator', (o, p) => {
    const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
    const base = (a, b) => {
      if (!p.numeric) return cmp(a, b);
      const x = a.split(/(\d+)/), y = b.split(/(\d+)/);
      for (let i = 0; i < Math.min(x.length, y.length); i++) { const r = i % 2 ? cmp(+x[i], +y[i]) : cmp(x[i], y[i]); if (r) return r; }
      return cmp(x.length, y.length);
    };
    const compare = (a, b) => {
      a = String(a); b = String(b);
      return a === b ? 0 : base(fold(a), fold(b)) || (p.sensitivity === 'base' ? 0 : p.sensitivity === 'accent' ? cmp(a.toLowerCase(), b.toLowerCase()) : cmp(b, a));
    };
    Object.defineProperty(o, 'compare', { value: compare, configurable: true });
  }, { resolvedOptions() { return { locale: this._l, usage: this._o.usage || 'sort', sensitivity: this._o.sensitivity || 'variant', numeric: !!this._o.numeric, ignorePunctuation: false, collation: 'default', caseFirst: 'false' }; } });
  const PluralRules = make('PluralRules', null, {
    select(n) {
      n = Number(n);
      if (this._o.type !== 'ordinal') return n === 1 ? 'one' : 'other';
      const a = n % 10, b = n % 100;
      return a === 1 && b !== 11 ? 'one' : a === 2 && b !== 12 ? 'two' : a === 3 && b !== 13 ? 'few' : 'other';
    },
    resolvedOptions() { return { locale: this._l, type: this._o.type || 'cardinal', pluralCategories: this._o.type === 'ordinal' ? ['few', 'one', 'two', 'other'] : ['one', 'other'] }; },
  });
  const RelativeTimeFormat = make('RelativeTimeFormat', null, {
    format(v, u) { return join(this.formatToParts(v, u)); },
    formatToParts(v, u) {
      v = Number(v); u = String(u).replace(/s$/, '');
      if (!/^(second|minute|hour|day|week|month|quarter|year)$/.test(u)) throw new RangeError('Invalid unit argument for format() ' + u);
      if (this._o.numeric === 'auto') {
        const w = u === 'day' ? { '-1': 'yesterday', 0: 'today', 1: 'tomorrow' }[v] : u === 'second' ? (v === 0 ? 'now' : undefined) : { '-1': 'last ' + u, 0: 'this ' + u, 1: 'next ' + u }[v];
        if (w && !(/^(minute|hour)$/.test(u) && v)) return [{ type: 'literal', value: w }];
      }
      const past = v < 0 || Object.is(v, -0), n = Math.abs(v), name = ' ' + u + (n === 1 ? '' : 's');
      const num = new NumberFormat(this._l).formatToParts(n).map(x => ({ ...x, unit: u }));
      return past ? [...num, { type: 'literal', value: name + ' ago' }] : [{ type: 'literal', value: 'in ' }, ...num, { type: 'literal', value: name }];
    },
    resolvedOptions() { return { locale: this._l, style: this._o.style || 'long', numeric: this._o.numeric || 'always', numberingSystem: 'latn' }; },
  });
  const ListFormat = make('ListFormat', null, {
    format(a) { return join(this.formatToParts(a)); },
    formatToParts(list) {
      const a = [...(list || [])], w = this._o.type === 'unit' ? '' : this._o.type === 'disjunction' ? 'or ' : 'and ', out = [];
      a.forEach((x, i) => {
        if (i) out.push({ type: 'literal', value: i < a.length - 1 ? ', ' : a.length === 2 && w ? ' ' + w : ', ' + w });
        out.push({ type: 'element', value: String(x) });
      });
      return out;
    },
    resolvedOptions() { return { locale: this._l, type: this._o.type || 'conjunction', style: this._o.style || 'long' }; },
  });
  const Segmenter = make('Segmenter', null, {
    segment(s) {
      s = String(s);
      const kind = this._o.granularity || 'grapheme', out = [];
      const re = kind === 'word' ? /[\p{L}\p{N}\p{M}_]+(?:['’.][\p{L}\p{N}\p{M}_]+)*|\s+|./gsu : kind === 'sentence' ? /[^.!?]+[.!?]*\s*|[.!?]+\s*/gsu : /\r\n|\p{RI}\p{RI}|.[\p{M}\u200d\ufe0f\u{1f3fb}-\u{1f3ff}]*(?:(?<=\u200d).[\p{M}\u200d\ufe0f\u{1f3fb}-\u{1f3ff}]*)*/gsu;
      for (const m of s.matchAll(re)) out.push({ segment: m[0], index: m.index, input: s, ...(kind === 'word' ? { isWordLike: /[\p{L}\p{N}]/u.test(m[0]) } : {}) });
      return { [Symbol.iterator]: () => out[Symbol.iterator](), containing: (i = 0) => out.find(x => i >= x.index && i < x.index + x.segment.length) };
    },
    resolvedOptions() { return { locale: this._l, granularity: this._o.granularity || 'grapheme' }; },
  });
  // No name tables: the code itself is what `of` returns for names it does not know.
  const DisplayNames = make('DisplayNames', null, {
    of(c) { return this._o.type === 'currency' && NAMES[c] ? NAMES[c] : this._o.fallback === 'none' ? undefined : String(c); },
    resolvedOptions() { return { locale: this._l, type: this._o.type, style: this._o.style || 'long', fallback: this._o.fallback || 'code' }; },
  });
  class Locale {
    constructor(tag, opts) {
      const [base] = canon(String(tag)).split(/-u-/), p = base.split('-');
      Object.assign(this, { baseName: base, language: p[0], script: p.find((x, i) => i && x.length === 4), region: p.find((x, i) => i && /^([A-Z]{2}|\d{3})$/.test(x)) }, opts);
    }
    maximize() { return this; }
    minimize() { return this; }
    getTextInfo() { return { direction: /^(ar|he|fa|ur|yi|ps|sd|ug|dv)$/.test(this.language) ? 'rtl' : 'ltr' }; }
    get textInfo() { return this.getTextInfo(); }
    toString() { return this.baseName; }
  }
  const Intl = { NumberFormat, DateTimeFormat, Collator, PluralRules, RelativeTimeFormat, ListFormat, Segmenter, DisplayNames, Locale, getCanonicalLocales: l => localesOf(l).map(canon), supportedValuesOf: k => (k === 'currency' ? Object.keys(SYMBOLS) : k === 'unit' ? Object.keys(UNITS) : k === 'timeZone' ? ['UTC'] : []) };
  Object.defineProperty(Intl, Symbol.toStringTag, { value: 'Intl', configurable: true });
  g.__aib_install_props({ Intl });
})(globalThis);
)JS";

}  // namespace

const char* SharedJsRuntime::source_group(int group_id) noexcept {
  switch (group_id) {
    case 0: return kBootstrapCoreJs;
    case 1: return kBootstrapNetJs;
    case 2: return kBootstrapUrlJs;
    case 3: return kBootstrapObsJs;
    case 4: return kBootstrapStubsJs;
    case 5: return kBootstrapPlatformJs;
    case 6: return kBootstrapCompatJs;
    case 7: return kBootstrapIntlJs;
    default: return nullptr;
  }
}

}  // namespace aib

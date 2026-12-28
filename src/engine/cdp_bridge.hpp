#pragma once

namespace aib {

// Object handles for CDP clients (Runtime.evaluate, callFunctionOn, getProperties). Evaluated once
// per page, and only when a client asks. `doc` keeps handles of an earlier page from matching.
inline constexpr char kCdpBridgeJs[] = R"JS((doc) => {
  const objects = new Map(), rt = __aib_rt, geval = eval;
  let last = 0;
  const find = (id) => {
    if (!objects.has(id)) throw new Error('unknown handle');
    return objects.get(id).value;
  };
  const subtype = (v) => {
    if (Array.isArray(v)) return 'array';
    if (v.nodeType && (v.__id !== undefined || v === document)) return 'node';
    for (const [type, name] of [[Error, 'error'], [Promise, 'promise'], [Map, 'map'], [Set, 'set'],
                                [Date, 'date'], [RegExp, 'regexp']]) if (v instanceof type) return name;
    return ArrayBuffer.isView(v) ? 'typedarray' : undefined;
  };
  const describe = (v, kind, className) => {
    if (kind === 'error') return `${v.name}: ${v.message}\n${v.stack || ''}`.trimEnd();
    if (kind === 'node') return String(v.nodeName).toLowerCase();
    if (kind === 'array' || kind === 'typedarray') return `${className}(${v.length})`;
    return typeof v === 'function' || kind === 'date' || kind === 'regexp' ? String(v) : className;
  };
  const remote = (v, byValue, group) => {
    const type = typeof v;
    if (type === 'undefined') return { type };
    if (v === null) return { type, subtype: 'null', value: null };
    if (type === 'string' || type === 'boolean') return { type, value: v };
    if (type === 'bigint') return { type, unserializableValue: `${v}n`, description: `${v}n` };
    if (type === 'number') {
      const text = Object.is(v, -0) ? '-0' : String(v);
      return Number.isFinite(v) && text !== '-0' ? { type, value: v, description: text }
                                                 : { type, unserializableValue: text, description: text };
    }
    if (byValue && type === 'object') return { type, value: v };
    const objectId = `${doc}.${++last}`;
    objects.set(objectId, { value: v, group });
    if (type === 'symbol') return { type, description: String(v), objectId };
    const kind = subtype(v), className = (v.constructor && v.constructor.name) || 'Object';
    return { type, subtype: kind, className, description: describe(v, kind, className), objectId };
  };
  const special = { NaN, Infinity, '-Infinity': -Infinity, '-0': -0 };
  const argument = (a) => {
    if (a.objectId) return find(a.objectId);
    const u = a.unserializableValue;
    if (u === undefined) return a.value;
    return u in special ? special[u] : BigInt(u.slice(0, -1));
  };
  return {
    // Fails when the client names a handle this page does not have.
    prepare(json) {
      const p = JSON.parse(json);
      return { p, self: p.objectId ? find(p.objectId) : globalThis, args: (p.arguments || []).map(argument) };
    },
    call: ({ p, self, args }) => geval(`(${p.functionDeclaration}\n)`).apply(self, args),
    reply(v, { p }, threw) {
      const result = remote(v, p.returnByValue && !threw, p.objectGroup);
      if (!threw) return JSON.stringify({ result });
      return JSON.stringify({ result, exceptionDetails: {
        exceptionId: ++last, text: 'Uncaught', lineNumber: 0, columnNumber: 0, exception: result } });
    },
    'Runtime.getProperties'({ self }) {
      const result = [];
      for (const name of Object.getOwnPropertyNames(self)) {
        const { value, get, set, ...flags } = Object.getOwnPropertyDescriptor(self, name);
        const d = { name, ...flags, isOwn: true };
        if (get || set) Object.assign(d, { get: remote(get), set: remote(set) });
        else d.value = remote(value);
        result.push(d);
      }
      return JSON.stringify({ result });
    },
    'Runtime.releaseObject'({ p }) { objects.delete(p.objectId); return '{}'; },
    'Runtime.releaseObjectGroup'({ p }) {
      for (const [id, o] of objects) if (o.group === p.objectGroup) objects.delete(id);
      return '{}';
    },
    // Handles and DOM node ids name the same nodes in two ways.
    nodeId({ self }) { return JSON.stringify({ nodeId: self === document ? 1 : (self.__id || -1) + 1 }); },
    'DOM.resolveNode'({ p }) {
      const id = (p.nodeId || p.backendNodeId) - 1;
      return JSON.stringify({ object: remote(id ? rt._wrap(id) : document, false, p.objectGroup) });
    }
  };
})JS";

}  // namespace aib

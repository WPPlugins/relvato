/*
 * Relvato: real-user Core Web Vitals (beacon generation 3), part of the Relvato plugin.
 *
 * Loaded on public pages only while "Real-user Web Vitals" is on in Relvato → Settings. For a sample of page views
 * (window.relvatoVitals.sample, 15%) it measures how fast the page loaded and responded (LCP, INP, CLS, FCP, TTFB)
 * with the browser's PerformanceObserver, and when the visitor leaves the page sends the timings, the page type,
 * phone or computer, and, for a slow page, what was involved (a short CSS selector, a resource address without its
 * query string) to Relvato with navigator.sendBeacon. No cookies, no storage, nothing that identifies the visitor.
 *
 * Generated from Relvato's beacon source (vitalsBeaconRuntime); edit that and regenerate, not this file.
 */
(function() {
  var C = (function(c) {
    if (!c || !c.site) return null;
    return { site: c.site, template: c.template || "", sample: c.sample == null ? 1 : c.sample, endpoint: c.endpoint, style: "plugin" };
  })(window.relvatoVitals);
  if (!C || !C.site || Math.random() > (C.sample == null ? 1 : C.sample)) return;
  var dev = (window.innerWidth || 1024) < 768 ? "mobile" : "desktop";
  var tpl = C.template;
  if (!tpl) {
    var seg = (location.pathname || "/").split("/").filter(Boolean);
    tpl = (seg.length ? seg[0] : "home").slice(0, 40);
  }
  var G = { LCP: 2500, INP: 200, CLS: 0.1 };
  var m = {};
  function s(k, v) {
    m[k] = v;
  }
  function mask(t) {
    return String(t || "").replace(/[0-9a-f]{8,}/gi, "*").replace(/\d{4,}/g, "*");
  }
  function sel(n) {
    try {
      var o = [], d = 0;
      while (n && n.nodeType === 1 && d < 3 && !/^(HTML|BODY)$/.test(n.tagName)) {
        var p = n.tagName.toLowerCase();
        if (n.id && !/\d{4,}/.test(n.id)) {
          o.unshift(p + "#" + n.id);
          break;
        }
        var c = (typeof n.className === "string" ? n.className : "").trim().split(/\s+/).filter(function(x) {
          return x && x.length < 30 && !/\d{3,}/.test(x);
        }).slice(0, 2);
        o.unshift(c.length ? p + "." + c.join(".") : p);
        n = n.parentElement;
        d++;
      }
      return o.length ? mask(o.join(">")).slice(0, 120) : "body";
    } catch (e) {
      return "";
    }
  }
  function url(u) {
    try {
      var x = new URL(u, location.href);
      return (x.origin + mask(x.pathname)).slice(0, 160);
    } catch (e) {
      return "";
    }
  }
  var nav = null;
  try {
    nav = performance.getEntriesByType("navigation")[0];
    if (nav) s("TTFB", nav.responseStart);
  } catch (e) {
  }
  try {
    new PerformanceObserver(function(l) {
      l.getEntries().forEach(function(e) {
        if (e.name === "first-contentful-paint") s("FCP", e.startTime);
      });
    }).observe({ type: "paint", buffered: true });
  } catch (e) {
  }
  var lcp = null;
  try {
    new PerformanceObserver(function(l) {
      var es = l.getEntries(), e = es[es.length - 1];
      s("LCP", e.startTime);
      lcp = { t: e.startTime, el: sel(e.element), u: e.url || "" };
    }).observe({ type: "largest-contentful-paint", buffered: true });
  } catch (e) {
  }
  var cls = 0, clsBig = 0, clsEl = "";
  try {
    if ((PerformanceObserver.supportedEntryTypes || []).indexOf("layout-shift") >= 0) s("CLS", 0);
    new PerformanceObserver(function(l) {
      l.getEntries().forEach(function(e) {
        if (e.hadRecentInput) return;
        cls += e.value;
        if (e.value > clsBig) {
          var bestA = -1, bestN = null, whole = false;
          (e.sources || []).forEach(function(x) {
            var n = x.node;
            if (!n || n.nodeType !== 1) return;
            if (/^(HTML|BODY)$/.test(n.tagName)) {
              whole = true;
              return;
            }
            var r = x.currentRect || {}, ar = (r.width || 0) * (r.height || 0);
            if (ar > bestA) {
              bestA = ar;
              bestN = n;
            }
          });
          if (bestN || whole) {
            clsBig = e.value;
            clsEl = bestN ? sel(bestN) : "body";
          }
        }
      });
      s("CLS", cls);
    }).observe({ type: "layout-shift", buffered: true });
  } catch (e) {
  }
  var inp = null;
  try {
    new PerformanceObserver(function(l) {
      l.getEntries().forEach(function(e) {
        if (!e.interactionId) return;
        var pr = e.processingEnd - e.processingStart;
        if (!inp || e.duration > inp.d + 8) {
          inp = { id: e.interactionId, d: e.duration, t: e.startTime, n: e.name, el: sel(e.target), ps: e.processingStart, pe: e.processingEnd, pr: pr };
          s("INP", e.duration);
        } else if (e.interactionId === inp.id && pr > inp.pr) {
          inp.n = e.name;
          inp.el = sel(e.target) || inp.el;
          inp.ps = e.processingStart;
          inp.pe = e.processingEnd;
          inp.pr = pr;
          if (e.duration > inp.d) {
            inp.d = e.duration;
            s("INP", e.duration);
          }
        }
      });
    }).observe({ type: "event", buffered: true, durationThreshold: 40 });
  } catch (e) {
  }
  var lo = [];
  try {
    new PerformanceObserver(function(l) {
      l.getEntries().forEach(function(f) {
        if (lo.length < 60) lo.push({ s: f.startTime, e: f.startTime + f.duration, sc: (f.scripts || []).map(function(x) {
          return { u: x.sourceURL || "", i: x.invoker || "", d: x.duration || 0 };
        }) });
      });
    }).observe({ type: "long-animation-frame", buffered: true });
  } catch (e) {
  }
  function big(o) {
    var k = null, v = -1;
    for (var x in o) {
      if (o[x] > v) {
        v = o[x];
        k = x;
      }
    }
    return k;
  }
  function attrFor(k, v) {
    var a = [];
    if (!(v > G[k])) return a;
    try {
      if (k === "LCP" && lcp) {
        if (lcp.el) a.push({ kind: "element", target: lcp.el });
        if (lcp.u) a.push({ kind: "resource", target: url(lcp.u) });
        var ttfb = nav ? nav.responseStart : 0, r = lcp.u ? performance.getEntriesByName(lcp.u)[0] : null, rs = r ? r.requestStart || r.startTime : 0;
        a.push({ kind: "phase", target: big({ server: ttfb, "load-delay": r ? Math.max(0, rs - ttfb) : 0, "load-time": r ? Math.max(0, r.responseEnd - rs) : 0, "render-delay": Math.max(0, lcp.t - (r ? r.responseEnd : ttfb)) }) });
      }
      if (k === "INP" && inp) {
        if (inp.el) a.push({ kind: "element", target: inp.el, detail: inp.n });
        a.push({ kind: "phase", target: big({ "input-delay": inp.ps - inp.t, processing: inp.pe - inp.ps, presentation: inp.t + inp.d - inp.pe }) });
        var best = null;
        lo.forEach(function(f) {
          if (f.e < inp.t || f.s > inp.t + inp.d) return;
          f.sc.forEach(function(x) {
            if (!best || x.d > best.d) best = x;
          });
        });
        if (best) a.push({ kind: "script", target: best.u ? url(best.u) : "(inline script)", detail: mask(best.i).slice(0, 60) });
      }
      if (k === "CLS" && clsEl) a.push({ kind: "element", target: clsEl });
    } catch (e) {
    }
    return a.slice(0, 3);
  }
  var sent = false;
  function flush() {
    if (sent) return;
    var a = [];
    for (var k in m) {
      if (m[k] == null) continue;
      var it = { metric: k, value: m[k] };
      var at = G[k] != null ? attrFor(k, m[k]) : [];
      if (at.length) it.attr = at;
      a.push(it);
    }
    if (!a.length) return;
    sent = true;
    try {
      navigator.sendBeacon(C.endpoint, JSON.stringify({ site: C.site, template: tpl, device: dev, bv: 3, bs: C.style || "", metrics: a }));
    } catch (e) {
    }
  }
  addEventListener("visibilitychange", function() {
    if (document.visibilityState === "hidden") flush();
  });
  addEventListener("pagehide", flush);
})();

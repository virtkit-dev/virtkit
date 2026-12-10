// vk-hub web UI: hovering a usage chart gives, in its legend, each series' value at the point
// under the pointer, headed by that point's time in the browser's own time zone, and marks
// the point with a vertical line; leaving the chart brings the latest values back. The legend
// carries each point's start (`data-at`, seconds since the epoch), the seconds it spans
// (`data-step`, 0 for a sample), its position across the plot (`data-x`, in the SVG's units),
// and each series' value text (`data-v`, `|`-separated, empty where unmeasured). Listening on
// the document, it serves charts swapped in later too. Without this script the legend gives
// the latest values only.
// Loaded as a file: the policy allows no inline script, and nothing here evaluates code.
(function () {
  "use strict";

  // 24-hour clock whatever the locale, as time.js shows times.
  var seconds = new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });
  var clock = new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
  var dated = new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });

  // The legend's heading for a point from `at` lasting `step` seconds: a sample's time to the
  // second, a minute's alone, a longer interval's start and end; the date too when not today.
  function heading(at, step) {
    var from = new Date(at * 1000);
    var today = new Date().toDateString();
    if (step === 0) {
      return (from.toDateString() === today ? seconds : dated).format(from) + ":";
    }
    var start = (from.toDateString() === today ? clock : dated).format(from);
    if (step <= 60) {
      return start + ":";
    }
    var to = new Date((at + step) * 1000);
    var end = (to.toDateString() === from.toDateString() ? clock : dated).format(to);
    return start + "–" + end + ":";
  }

  // The chart shown at a point, and what its legend said before.
  var shown = null;

  function restore() {
    if (shown === null) {
      return;
    }
    var s = shown;
    shown = null;
    s.cursor.classList.remove("on");
    s.head.textContent = s.text;
    s.head.classList.toggle("unset", s.unset);
    for (var i = 0; i < s.items.length; i++) {
      var item = s.items[i];
      var b = item.li.querySelector("b");
      if (item.value === null) {
        if (b !== null) {
          b.previousSibling.remove();
          b.remove();
        }
      } else {
        b.textContent = item.value;
      }
    }
  }

  // Save what the legend of `figure` says, before it says another point's values.
  function remember(figure, legend, cursor) {
    var head = legend.querySelector("li.at");
    var lis = legend.querySelectorAll("li[data-v]");
    var items = [];
    for (var i = 0; i < lis.length; i++) {
      var b = lis[i].querySelector("b");
      items.push({ li: lis[i], value: b === null ? null : b.textContent });
    }
    return {
      figure: figure,
      cursor: cursor,
      head: head,
      text: head.textContent,
      unset: head.classList.contains("unset"),
      items: items,
    };
  }

  // The point of `legend` nearest `x`, in the SVG's units.
  function nearest(legend, x) {
    var xs = (legend.getAttribute("data-x") || "").split(" ");
    var best = -1;
    var distance = Infinity;
    for (var i = 0; i < xs.length; i++) {
      var d = Math.abs(parseFloat(xs[i]) - x);
      if (d < distance) {
        distance = d;
        best = i;
      }
    }
    return { i: best, x: xs[best] };
  }

  function move(e) {
    var svg = e.target instanceof Element ? e.target.closest("figure.chart svg") : null;
    var figure = svg === null ? null : svg.closest("figure.chart");
    var legend = figure === null ? null : figure.querySelector("ul.legend[data-at]");
    var cursor = svg === null ? null : svg.querySelector("line.cursor");
    if (legend === null || cursor === null || !figure.isConnected) {
      restore();
      return;
    }
    if (shown !== null && shown.figure !== figure) {
      restore();
    }
    var m = svg.getScreenCTM();
    if (m === null) {
      return;
    }
    var p = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
    var point = nearest(legend, p.x);
    var at = (legend.getAttribute("data-at") || "").split(" ")[point.i];
    if (point.i < 0 || at === undefined) {
      return;
    }
    if (shown === null) {
      shown = remember(figure, legend, cursor);
    }
    cursor.setAttribute("x1", point.x);
    cursor.setAttribute("x2", point.x);
    cursor.classList.add("on");
    shown.head.textContent = heading(
      parseInt(at, 10),
      parseInt(legend.getAttribute("data-step") || "0", 10)
    );
    shown.head.classList.remove("unset");
    for (var i = 0; i < shown.items.length; i++) {
      var li = shown.items[i].li;
      var value = (li.getAttribute("data-v") || "").split("|")[point.i] || "–";
      var b = li.querySelector("b");
      if (b === null) {
        b = document.createElement("b");
        li.append(" ", b);
      }
      b.textContent = value;
    }
  }

  document.addEventListener("pointermove", move);
  document.documentElement.addEventListener("pointerleave", restore);
  // A live update replaces the chart: what was saved is of one no longer shown.
  document.addEventListener("htmx:afterSwap", function () {
    if (shown !== null && !shown.figure.isConnected) {
      shown = null;
    }
  });
  document.addEventListener("htmx:oobAfterSwap", function () {
    if (shown !== null && !shown.figure.isConnected) {
      shown = null;
    }
  });
})();

// Hover, tap or drag across a usage plot to mark the nearest point with a vertical line.
// The legend shows each series' value at that point and its time in the browser's time zone.
// On a focused chart, Left and Right step through points, Home selects the first and End
// selects the latest. Only keyboard selections are announced. Escape on the focused chart,
// moving the pointer off the plot, scrolling the page or a containing element, or moving
// focus outside the chart restores the latest values. A tap survives lifting the finger.
//
// The legend supplies the first start in epoch seconds (`data-t0`), the interval in seconds
// (`data-step`, zero for a sample) and the optional latest point index (`data-latest`).
// On a grid, `data-n` is the point count. `data-x0` and `data-dx` give the origin and
// spacing in SVG units. Clamp each position to the two plot edges in `data-within`.
// Listed points carry offsets in seconds from the first (`data-at`) and SVG positions
// (`data-x`). Each series' `data-v` holds `|`-separated values, empty where unmeasured.
// An optional `small.over` shows the range mean, maximum or minimum as the selection changes.
// An optional `li.detail` row's `data-d` holds what each point adds, in the same way. Its
// text replaces the plot's own hover titles, which would repeat the legend.
//
// Document listeners also handle charts inserted by live updates. Without this script the
// legend shows the latest values. The content policy requires external scripts and forbids eval.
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
  var thisYear = new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
  var otherYear = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
  var thisYearSeconds = new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });
  var otherYearSeconds = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });

  // Include the year for dates outside this year and seconds when `exact`.
  function dated(d, exact) {
    var year = d.getFullYear() === new Date().getFullYear();
    if (exact) {
      return (year ? thisYearSeconds : otherYearSeconds).format(d);
    }
    return (year ? thisYear : otherYear).format(d);
  }

  // Samples show seconds. Intervals up to a minute show their start, longer ones both ends.
  // Include the date for starts outside today and ends on a different day from the start.
  function heading(at, step) {
    var from = new Date(at * 1000);
    var today = from.toDateString() === new Date().toDateString();
    if (step === 0) {
      return (today ? seconds.format(from) : dated(from, true)) + ":";
    }
    var start = today ? clock.format(from) : dated(from);
    if (step <= 60) {
      return start + ":";
    }
    var to = new Date((at + step) * 1000);
    var end = to.toDateString() === from.toDateString() ? clock.format(to) : dated(to);
    return start + "–" + end + ":";
  }

  function number(el, name) {
    return parseFloat(el.getAttribute(name) || "0");
  }

  // Decode point starts in epoch seconds and horizontal positions in SVG units.
  function points(legend) {
    var t0 = number(legend, "data-t0");
    var step = number(legend, "data-step");
    var ats = [];
    var xs = [];
    var listed = legend.getAttribute("data-at");
    if (listed !== null) {
      var at = listed === "" ? [] : listed.split(" ");
      var x = (legend.getAttribute("data-x") || "").split(" ");
      for (var i = 0; i < at.length; i++) {
        ats.push(t0 + parseFloat(at[i]));
        xs.push(parseFloat(x[i]));
      }
    } else {
      var n = number(legend, "data-n");
      var x0 = number(legend, "data-x0");
      var dx = number(legend, "data-dx");
      var within = (legend.getAttribute("data-within") || "").split(" ").map(parseFloat);
      for (var j = 0; j < n; j++) {
        ats.push(t0 + j * step);
        xs.push(Math.min(Math.max(x0 + j * dx, within[0]), within[1]));
      }
    }
    var latest = legend.getAttribute("data-latest");
    return {
      ats: ats,
      xs: xs,
      step: step,
      latest: latest === null ? xs.length - 1 : Math.min(parseInt(latest, 10), xs.length - 1),
    };
  }

  // The selected chart, its points and the legend to restore.
  var shown = null;

  function restore() {
    if (shown === null) {
      return;
    }
    var s = shown;
    shown = null;
    s.legend.setAttribute("aria-live", "off");
    s.cursor.classList.remove("on");
    s.head.textContent = s.text;
    s.head.classList.toggle("unset", s.unset);
    if (s.detail !== null) {
      s.detail.textContent = "";
      s.detail.removeAttribute("title");
      s.detail.classList.add("unset");
    }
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

  // Save the original legend on first selection. A new selection needs a connected chart
  // with a legend, a cursor and at least one point.
  function select(figure) {
    if (shown !== null && shown.figure === figure) {
      return shown;
    }
    restore();
    var legend = figure.querySelector("ul.legend[data-t0]");
    var cursor = figure.querySelector("svg line.cursor");
    if (legend === null || cursor === null || !figure.isConnected) {
      return null;
    }
    var p = points(legend);
    if (p.xs.length === 0) {
      return null;
    }
    var head = legend.querySelector("li.at");
    var detail = legend.querySelector("li.detail");
    var titles = figure.querySelectorAll("svg rect.hit > title");
    for (var t = 0; t < titles.length; t++) {
      titles[t].remove();
    }
    var lis = legend.querySelectorAll("li[data-v]");
    var items = [];
    for (var i = 0; i < lis.length; i++) {
      var b = lis[i].querySelector("b");
      items.push({
        li: lis[i],
        value: b === null ? null : b.textContent,
        values: (lis[i].getAttribute("data-v") || "").split("|"),
      });
    }
    shown = {
      figure: figure,
      legend: legend,
      cursor: cursor,
      head: head,
      text: head.textContent,
      unset: head.classList.contains("unset"),
      items: items,
      detail: detail,
      details: detail === null ? [] : (detail.getAttribute("data-d") || "").split("|"),
      points: p,
      i: -1,
    };
    return shown;
  }

  function show(s, i) {
    if (s.i === i && s.cursor.classList.contains("on")) {
      return;
    }
    s.i = i;
    var x = s.points.xs[i];
    s.cursor.setAttribute("x1", x);
    s.cursor.setAttribute("x2", x);
    s.cursor.classList.add("on");
    s.head.textContent = heading(s.points.ats[i], s.points.step);
    s.head.classList.remove("unset");
    for (var j = 0; j < s.items.length; j++) {
      var li = s.items[j].li;
      var b = li.querySelector("b");
      if (b === null) {
        b = document.createElement("b");
        var over = li.querySelector("small.over");
        li.insertBefore(document.createTextNode(" "), over);
        li.insertBefore(b, over);
      }
      b.textContent = s.items[j].values[i] || "–";
    }
    if (s.detail !== null) {
      var d = s.details[i] || "";
      s.detail.textContent = d;
      // The title shows the full text when the row is truncated.
      s.detail.title = d;
      s.detail.classList.toggle("unset", d === "");
    }
  }

  // Index of the nearest horizontal position.
  function nearest(xs, x) {
    var best = 0;
    for (var i = 1; i < xs.length; i++) {
      if (Math.abs(xs[i] - x) < Math.abs(xs[best] - x)) {
        best = i;
      }
    }
    return best;
  }

  function point(e) {
    var svg = e.target instanceof Element ? e.target.closest("figure.chart svg") : null;
    var s = svg === null ? null : select(svg.closest("figure.chart"));
    if (s === null) {
      restore();
      return;
    }
    var m = svg.getScreenCTM();
    if (m === null) {
      return;
    }
    var p = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
    // Suppress announcements as the pointer crosses points.
    s.legend.setAttribute("aria-live", "off");
    show(s, nearest(s.points.xs, p.x));
  }

  function key(e) {
    var figure = e.target instanceof Element && e.target.matches("figure.chart") ? e.target : null;
    if (figure === null || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) {
      return;
    }
    if (e.key === "Escape") {
      if (shown !== null && shown.figure === figure) {
        restore();
      }
      return;
    }
    var s = select(figure);
    if (s === null) {
      return;
    }
    var last = s.points.xs.length - 1;
    var latest = s.points.latest;
    // With no selection, Left and Right mark the latest point, or the last if none is latest.
    var unstepped = s.i < 0;
    var i;
    switch (e.key) {
      case "ArrowLeft":
        i = unstepped ? latest : Math.max(s.i - 1, 0);
        break;
      case "ArrowRight":
        i = unstepped ? latest : Math.min(s.i + 1, last);
        break;
      case "Home":
        i = 0;
        break;
      case "End":
        i = latest;
        break;
      default:
        return;
    }
    e.preventDefault();
    s.legend.setAttribute("aria-live", "polite");
    show(s, i);
  }

  document.addEventListener("pointermove", point);
  document.addEventListener("pointerdown", point);
  document.addEventListener("pointercancel", restore);
  // Keep the tapped point selected when the finger lifts.
  document.documentElement.addEventListener("pointerleave", function (e) {
    if (e.pointerType !== "touch") {
      restore();
    }
  });
  // Clear the selection when the page or a container of this chart scrolls.
  document.addEventListener(
    "scroll",
    function (e) {
      var t = e.target;
      if (shown !== null && (t === document || (t instanceof Node && t.contains(shown.figure)))) {
        restore();
      }
    },
    { capture: true, passive: true }
  );
  document.addEventListener("keydown", key);
  document.addEventListener("focusout", function (e) {
    if (shown !== null && shown.figure.contains(e.target) && !shown.figure.contains(e.relatedTarget)) {
      restore();
    }
  });
  // Focus and selection can be on different charts. Save both figures and the selected
  // timestamp before a live update replaces them so each can be restored independently.
  var kept = null;

  function keep() {
    var active = document.activeElement;
    var focused = active instanceof Element && active.matches("figure.chart[id]") ? active : null;
    var selected = null;
    if (shown !== null && shown.i >= 0 && shown.cursor.classList.contains("on")) {
      selected = shown;
    }
    kept =
      focused === null && selected === null
        ? null
        : {
            focused: focused,
            selected: selected === null ? null : selected.figure,
            at: selected === null ? null : selected.points.ats[selected.i],
          };
  }

  // htmx swaps navigation counts out of band before replacing the charts.
  // Wait until all saved figures have left the document.
  function reselect() {
    if (shown !== null && !shown.figure.isConnected) {
      shown = null;
    }
    var k = kept;
    if (k === null || (k.focused !== null && k.focused.isConnected)) {
      return;
    }
    if (k.selected !== null && k.selected.isConnected) {
      return;
    }
    kept = null;
    if (k.focused !== null) {
      var figure = document.getElementById(k.focused.id);
      var active = document.activeElement;
      if (figure !== null && figure !== active && (active === null || active === document.body)) {
        figure.focus({ preventScroll: true });
      }
    }
    if (k.selected === null || shown !== null) {
      return;
    }
    var chart = document.getElementById(k.selected.id);
    var s = chart === null ? null : select(chart);
    if (s === null) {
      return;
    }
    var i = s.points.ats.indexOf(k.at);
    if (i >= 0) {
      // Only a new keyboard selection should trigger a legend announcement.
      s.legend.setAttribute("aria-live", "off");
      show(s, i);
    }
  }

  document.addEventListener("htmx:sseBeforeMessage", keep);
  document.addEventListener("htmx:beforeSwap", keep);
  document.addEventListener("htmx:afterSwap", reselect);
  document.addEventListener("htmx:oobAfterSwap", reselect);
})();

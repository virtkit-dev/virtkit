// vk-hub web UI: a button with `data-check="all"` or `data-check="none"` checks or unchecks
// every checkbox of its fieldset, such as the nodes a rollout updates. In a
// `<fieldset data-runs-on>`, a lane's selection of pools and nodes, its `#runs-on` line
// follows the boxes ticked: the union of each ticked box's `data-nodes`, or, when none is
// ticked, the fieldset's `data-runs-on` text; `no node`, in red, when neither gives one. A
// `data-dismiss` button, such as a question's Cancel, empties `#flash`; every message swapped
// into `#flash` gets one, as the flash stays pinned to the window until dismissed. An opened
// `<details data-keep>` stays open across live updates. A `<details class="pick">` menu opens
// within the window, keeps its scroll position and focused link across live updates, and closes
// on Escape or when the user clicks or tabs out of it. Listening on the document, it serves
// what is swapped in later too. Without this script, boxes are checked individually,
// messages stay until replaced and dashboard legends still appear on hover.
// Loaded as a file: the policy allows no inline script, and nothing here evaluates code.
(function () {
  "use strict";

  function flash() {
    return document.getElementById("flash");
  }

  function closable() {
    var f = flash();
    if (f === null || f.firstChild === null || f.querySelector("[data-dismiss]") !== null) {
      return;
    }
    var button = document.createElement("button");
    button.type = "button";
    button.className = "secondary";
    button.setAttribute("data-dismiss", "");
    button.setAttribute("aria-label", "Dismiss");
    button.textContent = "\u00d7";
    f.appendChild(button);
  }
  document.addEventListener("htmx:oobAfterSwap", closable);
  document.addEventListener("htmx:afterSwap", closable);

  // The nodes a lane's ticked pools and nodes resolve to, as the server lists them on load.
  function runsOn(fieldset) {
    var line = fieldset.querySelector("#runs-on");
    var out = line === null ? null : line.querySelector("span");
    if (out === null) {
      return;
    }
    var boxes = fieldset.querySelectorAll("input[type=checkbox][data-nodes]");
    var seen = {};
    var names = [];
    var ticked = 0;
    for (var i = 0; i < boxes.length; i++) {
      if (!boxes[i].checked) {
        continue;
      }
      ticked++;
      var members = boxes[i].getAttribute("data-nodes").split("\n");
      for (var j = 0; j < members.length; j++) {
        if (members[j] !== "" && !Object.prototype.hasOwnProperty.call(seen, members[j])) {
          seen[members[j]] = true;
          names.push(members[j]);
        }
      }
    }
    // A pool typed in resolves on the server: until saved, it adds no node here.
    var idle = ticked === 0 ? fieldset.getAttribute("data-runs-on") : "";
    out.textContent = names.length > 0 ? names.join(", ") : idle || "no node";
    line.className = names.length === 0 && !idle ? "bad" : "";
  }
  document.addEventListener("change", function (e) {
    var fieldset = e.target instanceof Element ? e.target.closest("fieldset[data-runs-on]") : null;
    if (fieldset !== null) {
      runsOn(fieldset);
    }
  });

  document.addEventListener("click", function (e) {
    var dismiss = e.target instanceof Element ? e.target.closest("[data-dismiss]") : null;
    if (dismiss !== null && flash() !== null && flash().contains(dismiss)) {
      flash().className = "";
      flash().textContent = "";
      return;
    }
    var button = e.target instanceof Element ? e.target.closest("button[data-check]") : null;
    var fieldset = button === null ? null : button.closest("fieldset");
    if (fieldset === null) {
      return;
    }
    var on = button.getAttribute("data-check") === "all";
    var boxes = fieldset.querySelectorAll("input[type=checkbox]");
    for (var i = 0; i < boxes.length; i++) {
      boxes[i].checked = on;
    }
  });

  // A `<details data-keep="<key>">` a live update replaces stays as the viewer left it.
  var kept = {};
  document.addEventListener(
    "toggle",
    function (e) {
      var key = e.target instanceof Element ? e.target.getAttribute("data-keep") : null;
      if (key !== null) {
        kept[key] = e.target.open;
      }
      if (e.target instanceof Element && e.target.matches("details.pick")) {
        if (e.target.open) {
          place(e.target);
        } else {
          delete scrolled[key];
        }
      }
    },
    true
  );
  function reopen() {
    var all = document.querySelectorAll("details[data-keep]");
    for (var i = 0; i < all.length; i++) {
      var key = all[i].getAttribute("data-keep");
      if (kept[key] === true && !all[i].open) {
        all[i].open = true;
        if (all[i].matches("details.pick")) {
          place(all[i]);
          all[i].querySelector("ul").scrollTop = scrolled[key] || 0;
          refocus(all[i]);
        }
      }
    }
  }

  // Move an open menu that extends past the right edge of the window to the left until it fits,
  // but not past the left edge.
  function place(menu) {
    var list = menu.querySelector("ul");
    list.style.left = "";
    var box = list.getBoundingClientRect();
    var over = box.right - document.documentElement.clientWidth;
    if (over > 0) {
      list.style.left = -Math.min(over, box.left) + "px";
    }
  }

  // A live update replaces an open menu with a closed one. htmx cannot give the focus back to a
  // link of this menu: it finds elements by ID, which the links do not have, and it does so
  // before `reopen` runs, while the menu is closed. So before each update, note which menu has
  // the focus, and which of its links. In some browsers the list itself can have the focus.
  var focused = null;
  document.addEventListener("htmx:sseBeforeMessage", function () {
    var active = document.activeElement;
    var menu = active !== null ? active.closest("details.pick") : null;
    focused =
      menu === null
        ? null
        : { key: menu.getAttribute("data-keep"), href: active.getAttribute("href") };
  });
  // Focus that link in the reopened `menu`. If the link is gone, or if no link had the focus,
  // focus the menu's button.
  function refocus(menu) {
    if (focused === null || focused.key !== menu.getAttribute("data-keep")) {
      return;
    }
    var to = menu.querySelector("summary");
    var links = menu.querySelectorAll("a");
    for (var i = 0; i < links.length; i++) {
      if (links[i].getAttribute("href") === focused.href) {
        to = links[i];
      }
    }
    focused = null;
    to.focus({ preventScroll: true });
  }

  // The scroll position of each open menu, by its `data-keep`.
  var scrolled = {};
  document.addEventListener(
    "scroll",
    function (e) {
      if (e.target instanceof Element && e.target.matches("details.pick > ul")) {
        scrolled[e.target.parentElement.getAttribute("data-keep")] = e.target.scrollTop;
      }
    },
    true
  );
  function closeMenus(except) {
    var open = document.querySelectorAll("details.pick[open]");
    for (var i = 0; i < open.length; i++) {
      if (except === null || !open[i].contains(except)) {
        open[i].open = false;
      }
    }
    return open;
  }
  document.addEventListener("click", function (e) {
    closeMenus(e.target);
  });
  document.addEventListener("focusout", function (e) {
    // `relatedTarget` is null when the window loses the focus or a live update removes the
    // focused link: the menu then stays open.
    if (e.relatedTarget !== null) {
      closeMenus(e.relatedTarget);
    }
  });
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") {
      return;
    }
    var closed = closeMenus(null);
    if (closed.length > 0) {
      closed[0].querySelector("summary").focus();
    }
  });
  document.addEventListener("htmx:afterSwap", reopen);
  document.addEventListener("htmx:afterSettle", reopen);
  document.addEventListener("htmx:sseMessage", reopen);

  // Remember the dashboard legend preference across views and visits.
  var LEGENDS = "vk-hub.legends";
  function legends(shown) {
    if (shown) {
      document.documentElement.setAttribute("data-legends", "shown");
    } else {
      document.documentElement.removeAttribute("data-legends");
    }
    var buttons = document.querySelectorAll("button[data-legends]");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].hidden = false;
      buttons[i].setAttribute("aria-pressed", shown ? "true" : "false");
    }
  }
  var stored = null;
  try {
    stored = window.localStorage.getItem(LEGENDS);
  } catch (e) {}
  legends(stored === "shown");
  document.addEventListener("click", function (e) {
    var button = e.target instanceof Element ? e.target.closest("button[data-legends]") : null;
    if (button === null) {
      return;
    }
    var shown = button.getAttribute("aria-pressed") !== "true";
    legends(shown);
    try {
      if (shown) {
        window.localStorage.setItem(LEGENDS, "shown");
      } else {
        window.localStorage.removeItem(LEGENDS);
      }
    } catch (e) {}
  });
})();

"use strict";

const toastElement = document.querySelector("#toast");
let toastTimer;
function toast(message) {
  toastElement.textContent = message;
  toastElement.classList.add("visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastElement.classList.remove("visible"), 4000);
}

const loginForm = document.querySelector("#login-form");
if (loginForm) {
  loginForm.addEventListener("submit", async event => {
    event.preventDefault();
    const button = loginForm.querySelector("button");
    button.disabled = true;
    try {
      const response = await fetch("/_/login", {method: "POST", headers: {"X-CSRF-Token": loginForm.elements.csrf.value}, body: new URLSearchParams(new FormData(loginForm))});
      if (response.ok && response.redirected) location.assign(response.url);
      else if (response.status === 429) toast("Zbyt wiele prób logowania. Spróbuj ponownie za minutę.");
      else if (response.status === 401) toast("Nieprawidłowe hasło.");
      else toast("Nie udało się zalogować. Odśwież stronę i spróbuj ponownie.");
    } catch { toast("Błąd połączenia."); }
    finally { button.disabled = false; }
  });
}

const dropzone = document.querySelector("#dropzone");
if (dropzone) {
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const input = document.querySelector("#files");
  const queue = document.querySelector("#queue");
  const fileSearch = document.querySelector("#file-search");
  const noSearchResults = document.querySelector("#no-search-results");
  const dialog = document.querySelector("#overwrite-dialog");
  const renameDialog = document.querySelector("#rename-dialog");
  const renameForm = document.querySelector("#rename-form");
  const renameInput = document.querySelector("#rename-name");
  const renameGenerate = document.querySelector("#rename-generate");
  const renameError = document.querySelector("#rename-error");
  const renameSubmit = document.querySelector("#rename-submit");
  let renamingName;
  let running = false;
  let changed = false;
  let failed = false;
  const pending = [];

  function formatSize(size) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let unit = 0;
    while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++; }
    return `${unit ? size.toFixed(1) : size} ${units[unit]}`;
  }
  document.querySelectorAll(".size").forEach(el => { el.textContent = formatSize(Number(el.dataset.size)); });
  document.querySelectorAll("time").forEach(el => {
    const date = new Date(el.dateTime);
    if (!Number.isNaN(date.valueOf())) el.textContent = date.toLocaleString("pl-PL");
  });
  const fileList = document.querySelector("#file-list");
  const toggleAllGroups = document.querySelector("#toggle-all-groups");
  const groupTemplate = document.querySelector("#group-template");
  const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const ITEMS = ".file-row, .group, .drag-placeholder";
  const groups = () => [...fileList.querySelectorAll(".group")];
  let collapseBeforeSearch = null;

  function setCollapsed(group, collapsed) {
    group.toggleAttribute("data-collapsed", collapsed);
    group.querySelector(".group-toggle").setAttribute("aria-expanded", String(!collapsed));
    group.querySelector(".group-body").inert = collapsed;
  }
  function refreshGroupControls() {
    const all = groups();
    for (const group of all) group.querySelector(".group-count").textContent = group.querySelectorAll(".file-row").length;
    toggleAllGroups.hidden = all.length === 0;
    toggleAllGroups.textContent = all.some(g => g.hasAttribute("data-collapsed")) ? "Rozwiń wszystkie" : "Zwiń wszystkie";
  }
  toggleAllGroups.addEventListener("click", () => {
    const collapse = !groups().some(g => g.hasAttribute("data-collapsed"));
    groups().forEach(g => setCollapsed(g, collapse));
    refreshGroupControls();
  });

  fileSearch.addEventListener("input", () => {
    const query = fileSearch.value.trim().toLowerCase();
    const rows = [...fileList.querySelectorAll(".file-row")];
    if (query && !collapseBeforeSearch) collapseBeforeSearch = new Map(groups().map(g => [g, g.hasAttribute("data-collapsed")]));
    let visible = 0;
    rows.forEach(row => {
      const matches = row.dataset.name.toLowerCase().includes(query);
      row.hidden = !matches;
      if (matches) visible++;
    });
    for (const group of groups()) {
      const hasMatches = [...group.querySelectorAll(".file-row")].some(row => !row.hidden);
      group.hidden = Boolean(query) && !hasMatches;
      if (query) setCollapsed(group, false);
    }
    if (!query && collapseBeforeSearch) {
      for (const [group, collapsed] of collapseBeforeSearch) if (group.isConnected) setCollapsed(group, collapsed);
      collapseBeforeSearch = null;
    }
    fileList.classList.toggle("searching", Boolean(query));
    noSearchResults.hidden = !query || rows.length === 0 || visible > 0;
    refreshGroupControls();
  });

  // FLIP: measure, mutate the DOM, then animate every item from its old to its new position.
  function flip(mutate) {
    if (reducedMotion.matches) { mutate(); return; }
    const before = new Map();
    for (const el of fileList.querySelectorAll(ITEMS)) before.set(el, el.getBoundingClientRect());
    mutate();
    const items = [...fileList.querySelectorAll(ITEMS)];
    items.forEach(el => el.getAnimations().forEach(animation => { if (animation.id === "flip") animation.cancel(); }));
    const after = new Map(items.map(el => [el, el.getBoundingClientRect()]));
    for (const el of items) {
      const old = before.get(el);
      if (!old) continue;
      const now = after.get(el);
      let dx = old.left - now.left;
      let dy = old.top - now.top;
      const parent = el.parentElement.closest(".group");
      if (parent && before.has(parent)) {
        dx -= before.get(parent).left - after.get(parent).left;
        dy -= before.get(parent).top - after.get(parent).top;
      }
      if (Math.abs(dx) < 0.5 && Math.abs(dy) < 0.5) continue;
      const animation = el.animate([{transform: `translate(${dx}px, ${dy}px)`}, {transform: "none"}],
        {duration: 220, easing: "cubic-bezier(.2, .8, .2, 1)"});
      animation.id = "flip";
    }
  }

  let saveQueue = Promise.resolve();
  function serializeLayout() {
    const items = [];
    for (const el of fileList.children) {
      if (el.matches(".file-row")) items.push({file: el.dataset.name});
      else if (el.matches(".group")) {
        const files = [...el.querySelectorAll(".file-row")].map(row => row.dataset.name);
        if (files.length) items.push({group: {name: el.querySelector(".group-name").textContent, files}});
      }
    }
    return {items};
  }
  function saveLayout() {
    const body = JSON.stringify(serializeLayout());
    saveQueue = saveQueue.then(async () => {
      try {
        const response = await fetch("/_/api/layout", {method: "PUT", headers: {"X-CSRF-Token": csrf, "Content-Type": "application/json"}, body});
        if (response.status === 409) throw new Error("lista plików zmieniła się w międzyczasie");
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
      } catch (error) {
        toast(`Nie udało się zapisać układu: ${error.message}. Odświeżam…`);
        setTimeout(() => location.reload(), 1500);
      }
    });
  }

  function createGroup(name) {
    const group = groupTemplate.content.firstElementChild.cloneNode(true);
    group.querySelector(".group-name").textContent = name;
    return group;
  }
  function removeEmptyGroups() {
    const empty = groups().filter(g => !g.querySelector(".file-row, .drag-placeholder"));
    if (empty.length) flip(() => empty.forEach(g => g.remove()));
    refreshGroupControls();
  }

  function startGroupRename(group) {
    const toggle = group.querySelector(".group-toggle");
    const nameElement = group.querySelector(".group-name");
    if (group.querySelector(".group-name-input")) return;
    const input = document.createElement("input");
    input.type = "text";
    input.className = "group-name-input";
    input.maxLength = 100;
    input.value = nameElement.textContent;
    input.setAttribute("aria-label", "Nazwa grupy");
    toggle.hidden = true;
    toggle.after(input);
    input.focus();
    input.select();
    let done = false;
    const finish = (commit, refocus) => {
      if (done) return;
      done = true;
      const name = input.value.trim();
      input.remove();
      toggle.hidden = false;
      if (commit && name && name !== nameElement.textContent) {
        nameElement.textContent = name;
        saveLayout();
      }
      if (refocus) toggle.focus();
    };
    input.addEventListener("keydown", event => {
      if (event.key === "Enter") { event.preventDefault(); finish(true, true); }
      else if (event.key === "Escape") { event.preventDefault(); finish(false, true); }
    });
    input.addEventListener("blur", () => finish(true, false));
  }

  let suppressClick = false;
  fileList.addEventListener("click", event => {
    if (suppressClick) { event.preventDefault(); event.stopPropagation(); suppressClick = false; return; }
    const toggle = event.target.closest(".group-toggle");
    if (toggle) {
      const group = toggle.closest(".group");
      setCollapsed(group, !group.hasAttribute("data-collapsed"));
      refreshGroupControls();
      return;
    }
    const rename = event.target.closest(".group-rename");
    if (rename) startGroupRename(rename.closest(".group"));
  }, true);

  // Dragging with pointer events: works for mouse, pen and touch (after a long press).
  let press = null;
  let drag = null;

  fileList.addEventListener("pointerdown", event => {
    if (drag || press || (event.pointerType === "mouse" && event.button !== 0)) return;
    if (fileSearch.value.trim() || event.target.closest(".actions, a, input")) return;
    const header = event.target.closest(".group-header");
    const source = header ? header.closest(".group") : event.target.closest(".file-row");
    if (!source) return;
    press = {source, pointerId: event.pointerId, x: event.clientX, y: event.clientY, touch: event.pointerType !== "mouse"};
    if (press.touch) press.timer = setTimeout(() => { if (press) beginDrag(press.x, press.y); }, 300);
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
    window.addEventListener("pointercancel", onPointerCancel);
  });

  function stopListening() {
    window.removeEventListener("pointermove", onPointerMove);
    window.removeEventListener("pointerup", onPointerUp);
    window.removeEventListener("pointercancel", onPointerCancel);
  }
  function onPointerMove(event) {
    if (event.pointerId !== (press || drag)?.pointerId) return;
    if (press) {
      const moved = Math.hypot(event.clientX - press.x, event.clientY - press.y);
      if (press.touch) {
        if (moved > 8) { clearTimeout(press.timer); press = null; stopListening(); }
        return;
      }
      if (moved < 6) return;
      beginDrag(event.clientX, event.clientY);
    }
    if (drag) { drag.x = event.clientX; drag.y = event.clientY; }
  }
  function onPointerUp(event) {
    if (event.pointerId !== (press || drag)?.pointerId) return;
    if (press) { clearTimeout(press.timer); press = null; stopListening(); return; }
    endDrag(false);
  }
  function onPointerCancel(event) {
    if (event.pointerId !== (press || drag)?.pointerId) return;
    if (press) { clearTimeout(press.timer); press = null; stopListening(); return; }
    endDrag(true);
  }
  document.addEventListener("touchmove", event => { if (drag) event.preventDefault(); }, {passive: false});
  document.addEventListener("contextmenu", event => { if (drag || press?.touch) event.preventDefault(); });
  document.addEventListener("keydown", event => { if (drag && event.key === "Escape") endDrag(true); });

  function beginDrag(x, y) {
    const {source, pointerId} = press;
    clearTimeout(press.timer);
    press = null;
    getSelection()?.removeAllRanges();
    const rect = source.getBoundingClientRect();
    const placeholder = document.createElement("div");
    placeholder.className = "drag-placeholder";
    placeholder.style.height = `${rect.height}px`;
    const ghost = source.cloneNode(true);
    ghost.classList.add("drag-ghost");
    ghost.setAttribute("aria-hidden", "true");
    ghost.style.width = `${rect.width}px`;
    ghost.style.left = `${rect.left}px`;
    ghost.style.top = `${rect.top}px`;
    document.body.append(ghost);
    drag = {
      source, pointerId, placeholder, ghost, x, y,
      startX: x, startY: y, origin: rect,
      isGroup: source.matches(".group"),
      originParent: source.parentElement, originNext: source.nextElementSibling,
      layoutBefore: JSON.stringify(serializeLayout()),
      target: null, hoverGroup: null, hoverTimer: null, frame: 0,
    };
    source.replaceWith(placeholder);
    document.body.classList.add("dragging");
    drag.frame = requestAnimationFrame(tick);
  }

  function tick() {
    if (!drag) return;
    const {ghost, x, y, startX, startY} = drag;
    ghost.style.transform = `translate(${x - startX}px, ${y - startY}px) scale(1.02)`;
    const edge = 70;
    if (y < edge) scrollBy(0, -Math.ceil((edge - y) / 5));
    else if (y > innerHeight - edge) scrollBy(0, Math.ceil((y - innerHeight + edge) / 5));
    locate(x, y);
    drag.frame = requestAnimationFrame(tick);
  }

  function topLevel(el) {
    while (el && el.parentElement !== fileList) el = el.parentElement?.closest(ITEMS);
    return el;
  }
  function setMergeTarget(target) {
    const current = drag.target;
    if (current?.el === target?.el && current?.type === target?.type) return;
    current?.el.classList.remove("drop-merge");
    target?.el.classList.add("drop-merge");
    drag.target = target;
    clearTimeout(drag.hoverTimer);
    if (target?.type === "join" && target.el.hasAttribute("data-collapsed")) {
      drag.hoverTimer = setTimeout(() => {
        if (drag?.target?.el !== target.el) return;
        flip(() => setCollapsed(target.el, false));
        refreshGroupControls();
      }, 650);
    }
  }
  function movePlaceholder(reference, before) {
    const {placeholder} = drag;
    if (before ? reference.previousElementSibling === placeholder : reference.nextElementSibling === placeholder) {
      setMergeTarget(null);
      return;
    }
    setMergeTarget(null);
    flip(() => before ? reference.before(placeholder) : reference.after(placeholder));
  }

  function locate(x, y) {
    const el = document.elementFromPoint(x, y);
    if (!el || !fileList.contains(el)) return;
    if (el.closest(".drag-placeholder")) { setMergeTarget(null); return; }
    if (drag.isGroup) {
      const item = topLevel(el.closest(ITEMS));
      if (!item || item === drag.placeholder) {
        if (el === fileList) placeAtEnd(y);
        return;
      }
      const rect = item.getBoundingClientRect();
      movePlaceholder(item, y < rect.top + rect.height / 2);
      return;
    }
    const header = el.closest(".group-header");
    if (header) {
      const group = header.closest(".group");
      const rect = header.getBoundingClientRect();
      const relative = (y - rect.top) / rect.height;
      const collapsed = group.hasAttribute("data-collapsed");
      if (relative < 0.25) movePlaceholder(group, true);
      else if (collapsed && relative > 0.75) movePlaceholder(group, false);
      else setMergeTarget({type: "join", el: group});
      return;
    }
    const row = el.closest(".file-row");
    if (row) {
      const rect = row.getBoundingClientRect();
      const relative = (y - rect.top) / rect.height;
      if (relative < 0.25) movePlaceholder(row, true);
      else if (relative > 0.75) movePlaceholder(row, false);
      else setMergeTarget({type: "merge", el: row});
      return;
    }
    if (el === fileList) placeAtEnd(y);
  }
  function placeAtEnd(y) {
    const items = [...fileList.children].filter(el => el.matches(ITEMS));
    const last = items.at(-1);
    if (last && last !== drag.placeholder && y > last.getBoundingClientRect().bottom) movePlaceholder(last, false);
  }

  function endDrag(cancel) {
    stopListening();
    const state = drag;
    drag = null;
    cancelAnimationFrame(state.frame);
    clearTimeout(state.hoverTimer);
    state.target?.el.classList.remove("drop-merge");
    document.body.classList.remove("dragging");
    suppressClick = true;
    setTimeout(() => { suppressClick = false; }, 0);
    const {source, placeholder, ghost, target} = state;
    let newGroup = null;
    flip(() => {
      if (cancel) {
        const next = state.originNext?.parentElement === state.originParent ? state.originNext : null;
        state.originParent.insertBefore(source, next);
        placeholder.remove();
        return;
      }
      if (target?.type === "join") {
        target.el.querySelector(".group-files").append(source);
      } else if (target?.type === "merge") {
        if (target.el.closest(".group")) target.el.after(source);
        else {
          newGroup = createGroup("Nowa grupa");
          target.el.replaceWith(newGroup);
          newGroup.querySelector(".group-files").append(target.el, source);
        }
      } else {
        placeholder.replaceWith(source);
      }
      placeholder.remove();
    });
    land(source, ghost, state);
    removeEmptyGroups();
    refreshGroupControls();
    if (newGroup) startGroupRename(newGroup);
    if (JSON.stringify(serializeLayout()) !== state.layoutBefore) saveLayout();
  }

  function land(source, ghost, state) {
    if (reducedMotion.matches) { ghost.remove(); return; }
    let rect = source.getBoundingClientRect();
    let fade = false;
    if (rect.height === 0) { rect = source.closest(".group").getBoundingClientRect(); fade = true; }
    source.classList.add("landing");
    const from = ghost.style.transform;
    const to = `translate(${rect.left - state.origin.left}px, ${rect.top - state.origin.top}px) scale(${fade ? 0.9 : 1})`;
    const animation = ghost.animate([{transform: from, opacity: 1}, {transform: to, opacity: fade ? 0 : 1}],
      {duration: 200, easing: "cubic-bezier(.2, .8, .2, 1)", fill: "forwards"});
    animation.finished.catch(() => {}).finally(() => { ghost.remove(); source.classList.remove("landing"); });
  }
  refreshGroupControls();

  async function replacePrompt(name) {
    document.querySelector("#overwrite-message").textContent = `Czy zastąpić „${name}”?`;
    dialog.returnValue = "cancel";
    dialog.showModal();
    return new Promise(resolve => dialog.addEventListener("close", () => resolve(dialog.returnValue === "replace"), {once: true}));
  }

  function send(file, overwrite, progress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `/_/api/upload?overwrite=${overwrite ? 1 : 0}`);
      xhr.setRequestHeader("X-CSRF-Token", csrf);
      xhr.upload.onprogress = event => {
        if (event.lengthComputable) progress.value = event.loaded / event.total * 100;
      };
      xhr.onload = () => resolve(xhr.status);
      xhr.onerror = () => reject(new Error("Błąd połączenia"));
      const form = new FormData();
      form.append("file", file, file.name);
      xhr.send(form);
    });
  }

  async function processQueue() {
    if (running) return;
    running = true;
    while (pending.length) {
      const file = pending.shift();
      const row = document.createElement("div");
      row.className = "upload-row";
      const label = document.createElement("span");
      label.textContent = file.name;
      const progress = document.createElement("progress");
      progress.max = 100;
      row.append(label, progress);
      queue.append(row);
      try {
        const check = await fetch(`/_/api/exists?name=${encodeURIComponent(file.name)}`, {method: "HEAD", cache: "no-store"});
        if (!check.ok && check.status !== 404) throw new Error("Nie udało się sprawdzić nazwy pliku");
        let overwrite = check.ok;
        if (overwrite && !await replacePrompt(file.name)) { row.remove(); continue; }
        let status = await send(file, overwrite, progress);
        if (status === 409 && !overwrite && await replacePrompt(file.name)) {
          status = await send(file, true, progress);
        }
        if (status >= 200 && status < 300) {
          changed = true;
          label.textContent = `${file.name} — gotowe`;
        } else if (status === 409) {
          row.remove();
        } else {
          throw new Error(`Nie udało się przesłać pliku (HTTP ${status})`);
        }
      } catch (error) {
        failed = true;
        label.textContent = `${file.name} — ${error.message}`;
        toast(error.message);
      }
    }
    running = false;
    if (changed && !failed) location.reload();
    else if (changed) toast("Odśwież stronę, aby zobaczyć przesłane pliki.");
  }
  function enqueue(files) { pending.push(...files); processQueue(); }
  input.addEventListener("change", () => { enqueue(input.files); input.value = ""; });
  for (const event of ["dragenter", "dragover"]) dropzone.addEventListener(event, e => {
    e.preventDefault(); dropzone.classList.add("dragging");
  });
  dropzone.addEventListener("dragleave", e => {
    if (!dropzone.contains(e.relatedTarget)) dropzone.classList.remove("dragging");
  });
  dropzone.addEventListener("drop", e => {
    e.preventDefault(); dropzone.classList.remove("dragging"); enqueue(e.dataTransfer.files);
  });
  // Browsers name every pasted screenshot "image.png"; give such files a unique, timestamped name.
  function pastedName(file, index) {
    if (!file.type.startsWith("image/") || (file.name && !/^image\.\w+$/i.test(file.name))) return file.name;
    const fromName = /\.(\w+)$/.exec(file.name || "")?.[1];
    const fromType = /^image\/([a-z0-9]+)/i.exec(file.type)?.[1]?.replace(/^jpeg$/i, "jpg");
    const extension = (fromName || fromType || "png").toLowerCase();
    const now = new Date();
    const pad = value => String(value).padStart(2, "0");
    const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    return `clipboard-${stamp}${index ? `-${index + 1}` : ""}.${extension}`;
  }
  document.addEventListener("paste", event => {
    if (drag || document.querySelector("dialog[open]")) return;
    if (event.target.closest?.("input, textarea, [contenteditable]")) return;
    const files = [...(event.clipboardData?.files || [])];
    if (!files.length) return;
    event.preventDefault();
    let renamed = 0;
    const named = files.map(file => {
      const name = pastedName(file, renamed);
      if (name === file.name) return file;
      renamed++;
      return new File([file], name, {type: file.type, lastModified: file.lastModified});
    });
    toast(named.length === 1 ? "Wklejono plik ze schowka." : `Wklejono pliki ze schowka: ${named.length}.`);
    enqueue(named);
  });
  document.querySelectorAll(".copy").forEach(button => button.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(button.dataset.url); toast("Link skopiowany."); }
    catch { toast("Nie udało się skopiować linku."); }
  }));
  document.querySelectorAll(".delete").forEach(button => button.addEventListener("click", async () => {
    if (!confirm(`Usunąć „${button.dataset.name}”?`)) return;
    button.disabled = true;
    try {
      const response = await fetch(`/_/api/files/${encodeURIComponent(button.dataset.name)}`, {method: "DELETE", headers: {"X-CSRF-Token": csrf}});
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      location.reload();
    } catch (error) { toast(`Nie udało się usunąć pliku: ${error.message}`); button.disabled = false; }
  }));
  document.querySelectorAll(".rename").forEach(button => button.addEventListener("click", () => {
    renamingName = button.dataset.name;
    renameInput.value = renamingName;
    renameError.textContent = "";
    renameDialog.showModal();
    renameInput.focus();
    renameInput.select();
  }));
  renameGenerate.addEventListener("click", () => {
    if (!globalThis.crypto?.getRandomValues) {
      renameError.textContent = "Generowanie losowej nazwy nie jest dostępne w tej przeglądarce.";
      return;
    }
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const randomBytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const randomName = Array.from(randomBytes, (byte, index) => {
      const character = alphabet[byte & 63];
      return index === 0 && character === "_" ? "-" : character;
    }).join("");
    const extensionIndex = renamingName.lastIndexOf(".");
    const extension = extensionIndex > 0 ? renamingName.slice(extensionIndex) : "";
    renameInput.value = randomName + extension;
    renameError.textContent = "";
  });
  document.querySelector("#rename-cancel").addEventListener("click", () => renameDialog.close());
  renameForm.addEventListener("submit", async event => {
    event.preventDefault();
    renameSubmit.disabled = true;
    renameError.textContent = "";
    try {
      const response = await fetch(`/_/api/files/${encodeURIComponent(renamingName)}`, {
        method: "PUT",
        headers: {"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        body: JSON.stringify({name: renameInput.value})
      });
      if (response.status === 400) renameError.textContent = "Ta nazwa pliku jest niedozwolona.";
      else if (response.status === 404) renameError.textContent = "Nie znaleziono pliku do zmiany nazwy.";
      else if (response.status === 409) renameError.textContent = "Plik o takiej nazwie już istnieje.";
      else if (!response.ok) throw new Error(`HTTP ${response.status}`);
      else {
        renameDialog.close();
        location.reload();
      }
    } catch (error) {
      renameError.textContent = `Nie udało się zmienić nazwy: ${error.message}`;
    } finally {
      renameSubmit.disabled = false;
    }
  });
  document.querySelector("#logout").addEventListener("click", async () => {
    try {
      const response = await fetch("/_/logout", {method: "POST", headers: {"X-CSRF-Token": csrf}});
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      location.assign("/_/login");
    } catch (error) { toast(`Nie udało się wylogować: ${error.message}`); }
  });
}

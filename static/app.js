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

function formatSize(size) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++; }
  return `${unit ? size.toFixed(1) : size} ${units[unit]}`;
}
function formatEntries(root) {
  root.querySelectorAll(".size").forEach(el => { el.textContent = formatSize(Number(el.dataset.size)); });
  root.querySelectorAll("time").forEach(el => {
    const date = new Date(el.dateTime);
    if (!Number.isNaN(date.valueOf())) el.textContent = date.toLocaleString("pl-PL");
  });
}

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

// File picker, drag-and-drop onto the drop zone and pasting from the clipboard all feed `enqueue`.
function wireDropzone(dropzone, input, enqueue, blocked = () => false) {
  input.addEventListener("change", () => { enqueue([...input.files]); input.value = ""; });
  for (const event of ["dragenter", "dragover"]) dropzone.addEventListener(event, e => {
    e.preventDefault(); dropzone.classList.add("dragging");
  });
  dropzone.addEventListener("dragleave", e => {
    if (!dropzone.contains(e.relatedTarget)) dropzone.classList.remove("dragging");
  });
  dropzone.addEventListener("drop", e => {
    e.preventDefault(); dropzone.classList.remove("dragging"); enqueue([...e.dataTransfer.files]);
  });
  document.addEventListener("paste", event => {
    if (blocked() || document.querySelector("dialog[open]")) return;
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
}
function queueRow(queue, name) {
  const row = document.createElement("div");
  row.className = "upload-row";
  const label = document.createElement("span");
  label.textContent = name;
  const progress = document.createElement("progress");
  progress.max = 100;
  row.append(label, progress);
  queue.append(row);
  return {row, label, progress};
}
function sendFile(url, csrf, file, progress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url);
    xhr.setRequestHeader("X-CSRF-Token", csrf);
    xhr.responseType = "json";
    xhr.upload.onprogress = event => {
      if (event.lengthComputable) progress.value = event.loaded / event.total * 100;
    };
    xhr.onload = () => resolve({status: xhr.status, body: xhr.response});
    xhr.onerror = () => reject(new Error("Błąd połączenia"));
    const form = new FormData();
    form.append("file", file, file.name);
    xhr.send(form);
  });
}

const publicLimits = document.querySelector("#public-limits");
if (publicLimits) {
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const token = document.querySelector('meta[name="public-token"]').content;
  const dropzone = document.querySelector("#dropzone");
  const input = document.querySelector("#files");
  const queue = document.querySelector("#queue");
  const optional = value => value === "" ? null : Number(value);
  const limits = {
    usedFiles: Number(publicLimits.dataset.usedFiles),
    maxFiles: optional(publicLimits.dataset.maxFiles),
    usedBytes: Number(publicLimits.dataset.usedBytes),
    maxBytes: optional(publicLimits.dataset.maxBytes),
  };
  const remainingFiles = () => limits.maxFiles === null ? Infinity : Math.max(0, limits.maxFiles - limits.usedFiles);
  const remainingBytes = () => limits.maxBytes === null ? Infinity : Math.max(0, limits.maxBytes - limits.usedBytes);
  let inactive = false;
  function renderLimits() {
    document.querySelector("#public-limit-files").textContent = limits.maxFiles === null
      ? `Przesłane pliki: ${limits.usedFiles} (bez limitu)`
      : `Pozostało plików: ${remainingFiles()} / ${limits.maxFiles}`;
    document.querySelector("#public-limit-bytes").textContent = limits.maxBytes === null
      ? `Przesłano: ${formatSize(limits.usedBytes)} (bez limitu rozmiaru)`
      : `Pozostało miejsca: ${formatSize(remainingBytes())} / ${formatSize(limits.maxBytes)}`;
    const exhausted = inactive || remainingFiles() === 0 || remainingBytes() === 0;
    document.querySelector("#public-limit-reached").hidden = !exhausted;
    if (inactive) document.querySelector("#public-limit-reached").textContent = "Ten link wygasł lub został usunięty.";
    dropzone.classList.toggle("disabled", exhausted);
    dropzone.inert = exhausted;
  }
  renderLimits();

  const pending = [];
  let running = false;
  async function processQueue() {
    if (running) return;
    running = true;
    while (pending.length) {
      const file = pending.shift();
      const {row, label, progress} = queueRow(queue, file.name);
      try {
        if (inactive) throw new Error("link jest nieaktywny");
        if (remainingFiles() === 0) throw new Error("osiągnięto limit liczby plików");
        if (file.size > remainingBytes()) throw new Error(`plik jest większy niż pozostałe miejsce (${formatSize(remainingBytes())})`);
        const {status, body} = await sendFile(`/_/api/public/upload?p=${encodeURIComponent(token)}`, csrf, file, progress);
        if (status >= 200 && status < 300) {
          limits.usedFiles++;
          limits.usedBytes += body.size;
          if (body.remaining_files !== null && limits.maxFiles !== null) limits.usedFiles = limits.maxFiles - body.remaining_files;
          if (body.remaining_bytes !== null && limits.maxBytes !== null) limits.usedBytes = limits.maxBytes - body.remaining_bytes;
          row.classList.add("done");
          progress.remove();
          label.textContent = body.name === file.name ? `${file.name} — gotowe` : `${file.name} — gotowe (zapisano jako „${body.name}”)`;
        } else if (status === 404) {
          inactive = true;
          throw new Error("link wygasł lub został usunięty");
        } else if (status === 403 && body?.error === "file_limit") {
          limits.usedFiles = limits.maxFiles ?? limits.usedFiles;
          throw new Error("osiągnięto limit liczby plików");
        } else if (status === 413) {
          throw new Error("przekroczono limit rozmiaru");
        } else if (status === 400 && body?.error === "invalid_name") {
          throw new Error("niedozwolona nazwa pliku");
        } else if (status === 409) {
          throw new Error("plik o tej nazwie już istnieje");
        } else {
          throw new Error(`nie udało się przesłać pliku (HTTP ${status})`);
        }
      } catch (error) {
        progress.remove();
        row.classList.add("failed");
        label.textContent = `${file.name} — ${error.message}`;
        toast(`Nie przesłano „${file.name}”: ${error.message}.`);
      }
      renderLimits();
    }
    running = false;
  }
  wireDropzone(dropzone, input, files => { pending.push(...files); processQueue(); });
}

const fileListElement = document.querySelector("#file-list");
if (fileListElement) {
  const dropzone = document.querySelector("#dropzone");
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const input = document.querySelector("#files");
  const queue = document.querySelector("#queue");
  const fileSearch = document.querySelector("#file-search");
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

  const fileList = fileListElement;
  formatEntries(fileList);
  let publicLinkList = document.querySelector("#public-link-list");
  formatEntries(publicLinkList);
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
    fileList.querySelector("#no-search-results").hidden = !query || rows.length === 0 || visible > 0;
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
  let savesPending = 0;
  function saveLayout() {
    const body = JSON.stringify(serializeLayout());
    savesPending++;
    saveQueue = saveQueue.then(async () => {
      try {
        const response = await fetch("/_/api/layout", {method: "PUT", headers: {"X-CSRF-Token": csrf, "Content-Type": "application/json"}, body});
        if (response.status === 409) throw new Error("lista plików zmieniła się w międzyczasie");
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
      } catch (error) {
        toast(`Nie udało się zapisać układu: ${error.message}. Odświeżam…`);
        setTimeout(() => location.reload(), 1500);
      } finally {
        savesPending--;
        maybeRefresh();
      }
    });
  }

  // Live updates: the server pushes a revision number after every change to files or layout, and the
  // list is re-rendered from a fresh copy of the page. Refreshing waits while the user is dragging,
  // renaming a group or saving a layout, so it never overwrites an action in progress.
  let pageRevision = Number(document.querySelector('meta[name="revision"]').content);
  let refreshPending = false;
  let refreshing = false;
  const busy = () => Boolean(drag || press || savesPending || fileList.querySelector(".group-name-input"));
  function maybeRefresh() {
    if (refreshPending && !refreshing && !busy()) refreshList();
  }
  function requestRefresh() {
    refreshPending = true;
    maybeRefresh();
  }
  // What the list shows, ignoring client-side state such as collapsed groups and formatted labels.
  function listSignature(root) {
    const row = el => [el.dataset.name, el.querySelector(".size")?.dataset.size, el.querySelector("time")?.dateTime];
    return JSON.stringify([...root.children].flatMap(el => {
      if (el.matches(".file-row")) return [row(el)];
      if (el.matches(".group")) return [[el.querySelector(".group-name").textContent, [...el.querySelectorAll(".file-row")].map(row)]];
      return [];
    }));
  }
  function itemKeys(root) {
    const keys = new Map();
    const seen = new Map();
    for (const el of root.querySelectorAll(".file-row, .group")) {
      let key;
      if (el.matches(".file-row")) key = `f:${el.dataset.name}`;
      else {
        const name = el.querySelector(".group-name").textContent;
        const index = seen.get(name) ?? 0;
        seen.set(name, index + 1);
        key = `g:${index}:${name}`;
      }
      keys.set(key, el);
    }
    return keys;
  }
  async function refreshList() {
    refreshPending = false;
    refreshing = true;
    try {
      const response = await fetch("/_/", {cache: "no-store"});
      if (response.redirected && new URL(response.url).pathname === "/_/login") { location.assign("/_/login"); return; }
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const next = new DOMParser().parseFromString(await response.text(), "text/html");
      const nextList = next.querySelector("#file-list");
      if (!nextList) throw new Error("niepoprawna odpowiedź");
      if (busy()) { refreshPending = true; return; }
      pageRevision = Number(next.querySelector('meta[name="revision"]')?.content ?? pageRevision);
      // Public link counters change with every public upload, so the list is always replaced.
      const nextLinks = next.querySelector("#public-link-list");
      if (nextLinks) {
        const adopted = document.adoptNode(nextLinks);
        formatEntries(adopted);
        publicLinkList.replaceWith(adopted);
        publicLinkList = adopted;
      }
      if (listSignature(nextList) === listSignature(fileList)) return;
      const before = itemKeys(fileList);
      const collapsed = new Map([...before].filter(([key]) => key.startsWith("g:")).map(([key, el]) => [key, el.hasAttribute("data-collapsed")]));
      const rects = new Map([...before].map(([key, el]) => [key, el.getBoundingClientRect()]));
      fileList.replaceChildren(...[...nextList.childNodes].map(node => document.adoptNode(node)));
      const after = itemKeys(fileList);
      for (const [key, group] of after) if (collapsed.has(key)) setCollapsed(group, collapsed.get(key));
      formatEntries(fileList);
      collapseBeforeSearch = null;
      if (fileSearch.value.trim()) fileSearch.dispatchEvent(new Event("input"));
      else { fileList.classList.remove("searching"); refreshGroupControls(); }
      if (!reducedMotion.matches) animateRefresh(after, rects);
    } catch (error) {
      toast(`Nie udało się odświeżyć listy plików: ${error.message}`);
    } finally {
      refreshing = false;
      maybeRefresh();
    }
  }
  // FLIP across the swap: items are matched by file name or group, new ones fade in.
  function animateRefresh(after, rects) {
    const now = new Map([...after].map(([key, el]) => [key, el.getBoundingClientRect()]));
    const keyOf = new Map([...after].map(([key, el]) => [el, key]));
    for (const [key, el] of after) {
      if (el.offsetParent === null) continue;
      const old = rects.get(key);
      if (!old) {
        el.animate([{opacity: 0}, {opacity: 1}], {duration: 220, easing: "ease-out"});
        continue;
      }
      let dx = old.left - now.get(key).left;
      let dy = old.top - now.get(key).top;
      const parent = el.parentElement.closest(".group");
      const parentKey = parent && keyOf.get(parent);
      if (parentKey && rects.has(parentKey)) {
        dx -= rects.get(parentKey).left - now.get(parentKey).left;
        dy -= rects.get(parentKey).top - now.get(parentKey).top;
      }
      if (Math.abs(dx) < 0.5 && Math.abs(dy) < 0.5) continue;
      el.animate([{transform: `translate(${dx}px, ${dy}px)`}, {transform: "none"}],
        {duration: 220, easing: "cubic-bezier(.2, .8, .2, 1)"});
    }
  }
  const events = new EventSource("/_/api/events");
  events.addEventListener("revision", event => {
    if (Number(event.data) !== pageRevision) requestRefresh();
  });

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
      maybeRefresh();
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
    if (rename) { startGroupRename(rename.closest(".group")); return; }
    // File actions are delegated because live updates replace the rows.
    const copy = event.target.closest(".copy");
    if (copy) { copyLink(copy); return; }
    const remove = event.target.closest(".delete");
    if (remove) { deleteFile(remove); return; }
    const renameFile = event.target.closest(".rename");
    if (renameFile) openRenameDialog(renameFile);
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
    // A live update may have been deferred by the press or drag that just ended.
    setTimeout(maybeRefresh, 0);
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

  async function send(file, overwrite, progress) {
    return (await sendFile(`/_/api/upload?overwrite=${overwrite ? 1 : 0}`, csrf, file, progress)).status;
  }

  async function processQueue() {
    if (running) return;
    running = true;
    while (pending.length) {
      const file = pending.shift();
      const {row, label, progress} = queueRow(queue, file.name);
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
          row.classList.add("done");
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
    if (changed) {
      changed = false;
      await refreshList();
      // Finished uploads are now in the list; failed ones stay visible with their error.
      if (!failed) queue.querySelectorAll(".upload-row.done").forEach(row => row.remove());
    }
    failed = false;
  }
  function enqueue(files) { pending.push(...files); processQueue(); }
  wireDropzone(dropzone, input, enqueue, () => Boolean(drag));

  // Public upload links: created in a dialog, listed in the header, copied or deleted from there.
  const publicLinkDialog = document.querySelector("#public-link-dialog");
  const publicLinkForm = document.querySelector("#public-link-form");
  const publicLinkError = document.querySelector("#public-link-error");
  const publicLinkSubmit = document.querySelector("#public-link-submit");
  document.querySelector("#new-public-link").addEventListener("click", () => {
    publicLinkForm.reset();
    publicLinkError.textContent = "";
    publicLinkDialog.showModal();
  });
  document.querySelector("#public-link-cancel").addEventListener("click", () => publicLinkDialog.close());
  publicLinkForm.addEventListener("submit", async event => {
    event.preventDefault();
    const fields = publicLinkForm.elements;
    const number = field => {
      const value = field.value.trim();
      if (!value) return null;
      const parsed = Number(value);
      if (!Number.isInteger(parsed) || parsed < 1) throw new Error(`Pole „${field.labels[0]?.textContent ?? field.name}” musi być dodatnią liczbą całkowitą.`);
      return parsed;
    };
    let body;
    try {
      const expires = number(fields.expires);
      body = {
        max_files: number(fields.max_files),
        max_mb: number(fields.max_mb),
        expires_hours: expires === null ? null : expires * Number(fields.expires_unit.value),
        utc_offset_minutes: -new Date().getTimezoneOffset(),
      };
    } catch (error) { publicLinkError.textContent = error.message; return; }
    publicLinkSubmit.disabled = true;
    publicLinkError.textContent = "";
    try {
      const response = await fetch("/_/api/public-links", {method: "POST", headers: {"X-CSRF-Token": csrf, "Content-Type": "application/json"}, body: JSON.stringify(body)});
      if (response.status === 400 || response.status === 422) { publicLinkError.textContent = "Nieprawidłowe wartości limitów."; return; }
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const {url} = await response.json();
      publicLinkDialog.close();
      try { await navigator.clipboard.writeText(url); toast("Link publiczny utworzony i skopiowany."); }
      catch { toast("Link publiczny utworzony."); }
      await refreshList();
    } catch (error) {
      publicLinkError.textContent = `Nie udało się utworzyć linku: ${error.message}`;
    } finally {
      publicLinkSubmit.disabled = false;
    }
  });
  document.querySelector("#public-links").addEventListener("click", async event => {
    const copy = event.target.closest(".link-copy");
    if (copy) { copyLink(copy); return; }
    const remove = event.target.closest(".link-delete");
    if (!remove) return;
    if (!confirm(`Usunąć link publiczny „${remove.dataset.token}”? Przesłane pliki zostaną.`)) return;
    remove.disabled = true;
    try {
      const response = await fetch(`/_/api/public-links/${encodeURIComponent(remove.dataset.token)}`, {method: "DELETE", headers: {"X-CSRF-Token": csrf}});
      if (!response.ok && response.status !== 404) throw new Error(`HTTP ${response.status}`);
      await refreshList();
    } catch (error) { toast(`Nie udało się usunąć linku: ${error.message}`); remove.disabled = false; }
  });

  async function copyLink(button) {
    try { await navigator.clipboard.writeText(button.dataset.url); toast("Link skopiowany."); }
    catch { toast("Nie udało się skopiować linku."); }
  }
  async function deleteFile(button) {
    if (!confirm(`Usunąć „${button.dataset.name}”?`)) return;
    button.disabled = true;
    try {
      const response = await fetch(`/_/api/files/${encodeURIComponent(button.dataset.name)}`, {method: "DELETE", headers: {"X-CSRF-Token": csrf}});
      if (response.status === 404) toast("Ten plik został już usunięty.");
      else if (!response.ok) throw new Error(`HTTP ${response.status}`);
      await refreshList();
    } catch (error) { toast(`Nie udało się usunąć pliku: ${error.message}`); button.disabled = false; }
  }
  function openRenameDialog(button) {
    renamingName = button.dataset.name;
    renameInput.value = renamingName;
    renameError.textContent = "";
    renameDialog.showModal();
    renameInput.focus();
    const extensionIndex = renamingName.lastIndexOf(".");
    if (extensionIndex > 0) renameInput.setSelectionRange(0, extensionIndex);
    else renameInput.select();
  }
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
        await refreshList();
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

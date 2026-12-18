/* ============================================================
   Keyhaven (formerly Site Vault Pro v4)
   - Master password + AES-256-GCM encryption (Web Crypto)
   - Change master password, categories, notes, favorites
   - Search, edit, copy, password generator + strength meter
   - Encrypted export / import backup, dark & light mode
   - Auto-lock with warning, auto-hide shown passwords
   ============================================================ */

const ENCRYPTED_KEY = "siteVaultEncrypted"; // encrypted storage
const OLD_KEY = "siteVaultItems";           // old plain storage (migrated)
const THEME_KEY = "siteVaultTheme";
const PBKDF2_ITERATIONS = 600000;           // OWASP recommendation for PBKDF2-SHA256
const LEGACY_ITERATIONS = 150000;           // vaults created before the count was stored
const MIN_ITERATIONS = 100000;              // sanity bounds for counts read from files
const MAX_ITERATIONS = 5000000;
const BACKUP_TYPE = "site-vault-backup";    // marks an encrypted backup file
const MIN_MASTER_LENGTH = 8;
const MIN_BACKUP_PASSWORD_LENGTH = 12;
const LIMITS = { name: 100, url: 2048, contact: 150, pass: 512, notes: 500 };
const CATEGORIES = ["Other", "Social", "Email", "AI", "Gaming", "Banking", "Shopping", "Work", "Entertainment"];
const AUTO_LOCK_MS = 5 * 60 * 1000;         // lock after 5 min of inactivity
const AUTO_HIDE_MS = 15 * 1000;             // hide a shown password after 15 s

// ----- DOM -----
const lockScreen = document.getElementById("lock-screen");
const lockForm = document.getElementById("lock-form");
const lockSubtitle = document.getElementById("lock-subtitle");
const lockBtn = document.getElementById("lock-btn");
const lockError = document.getElementById("lock-error");
const migrationNote = document.getElementById("migration-note");
const masterPassInput = document.getElementById("master-password");
const masterConfirmInput = document.getElementById("master-password-confirm");
const masterStrengthWrap = document.getElementById("master-strength-wrap");
const masterStrengthBar = document.getElementById("master-strength-bar");
const masterStrengthText = document.getElementById("master-strength-text");
const forgotBtn = document.getElementById("forgot-btn");

const app = document.getElementById("app");
const vaultStats = document.getElementById("vault-stats");
const vaultForm = document.getElementById("vault-form");
const formTitle = document.getElementById("form-title");
const submitBtn = document.getElementById("submit-btn");
const cancelEditBtn = document.getElementById("cancel-edit");
const formError = document.getElementById("form-error");
const nameInput = document.getElementById("f-name");
const urlInput = document.getElementById("f-url");
const contactInput = document.getElementById("f-contact");
const passInput = document.getElementById("f-pass");
const categoryInput = document.getElementById("f-category");
const notesInput = document.getElementById("f-notes");
const genLength = document.getElementById("gen-length");
const genSymbols = document.getElementById("gen-symbols");
const strengthBar = document.getElementById("strength-bar");
const strengthText = document.getElementById("strength-text");
const searchInput = document.getElementById("search");
const sortSelect = document.getElementById("sort");
const filterCategory = document.getElementById("filter-category");
const listEl = document.getElementById("vault-list");
const emptyState = document.getElementById("empty-state");
const healthBackdrop = document.getElementById("health-backdrop");
const healthContent = document.getElementById("health-content");

// ----- State -----
let items = [];            // decrypted accounts (memory only)
let cryptoKey = null;      // derived AES key (memory only)
let vaultIter = PBKDF2_ITERATIONS; // PBKDF2 iterations used by this vault
let vaultSalt = null;      // Uint8Array
let editingId = null;
let setupMode = false;     // true = creating a master password
let visiblePasswords = new Set();
let visibleTimers = new Map(); // id -> auto-hide timeout
let autoLockTimer = null;
let autoLockWarnTimer = null;

// ----- Icons (inline SVG) -----
const ICONS = {
    eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
    eyeOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>',
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
    star: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>',
    starFilled: '<svg viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>',
    sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
    moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>'
};

// ============================================================
// Crypto helpers (PBKDF2 -> AES-256-GCM)
// ============================================================
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64(bytes) {
    let binary = "";
    bytes.forEach((b) => { binary += String.fromCharCode(b); });
    return btoa(binary);
}
function fromBase64(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

async function deriveKey(password, salt, iterations) {
    const keyMaterial = await crypto.subtle.importKey(
        "raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}

async function saveVault() {
    try {
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ciphertext = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            cryptoKey,
            encoder.encode(JSON.stringify(items))
        );
        localStorage.setItem(ENCRYPTED_KEY, JSON.stringify({
            v: 3,
            iter: vaultIter,
            salt: toBase64(vaultSalt),
            iv: toBase64(iv),
            data: toBase64(new Uint8Array(ciphertext))
        }));
        writeAutoBackup();
        return true;
    } catch {
        toast("Could not save — browser storage may be full. Export a backup now.", true);
        return false;
    }
}

function validIterations(n) {
    return Number.isInteger(n) && n >= MIN_ITERATIONS && n <= MAX_ITERATIONS;
}

async function unlockVault(password, stored) {
    const salt = fromBase64(stored.salt);
    // Vaults created before v3 did not store the iteration count
    const iterations = stored.iter === undefined ? LEGACY_ITERATIONS : stored.iter;
    if (!validIterations(iterations)) throw new Error("Corrupted vault");

    const key = await deriveKey(password, salt, iterations);
    const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: fromBase64(stored.iv) },
        key,
        fromBase64(stored.data)
    ); // throws if the password is wrong
    const data = JSON.parse(decoder.decode(plaintext));
    if (!Array.isArray(data)) throw new Error("Corrupted vault");

    vaultSalt = salt;
    cryptoKey = key;
    vaultIter = iterations;
    items = data;

    // Upgrade old vaults to the current iteration count (with a fresh salt)
    if (iterations < PBKDF2_ITERATIONS) {
        vaultSalt = crypto.getRandomValues(new Uint8Array(16));
        vaultIter = PBKDF2_ITERATIONS;
        cryptoKey = await deriveKey(password, vaultSalt, vaultIter);
        await saveVault();
    }
}

// ============================================================
// Validation of imported / migrated entries (untrusted data)
// ============================================================
function asText(value) {
    return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

// Returns a clean entry or null if it is unusable
function sanitizeEntry(entry) {
    if (!entry || typeof entry !== "object") return null;
    const name = asText(entry.name).trim();
    const contact = asText(entry.contact).trim();
    const pass = asText(entry.pass);
    if (!name || !contact || !pass) return null;
    if (name.length > LIMITS.name || contact.length > LIMITS.contact || pass.length > LIMITS.pass) return null;

    let url;
    try { url = normalizeUrl(asText(entry.url)); }
    catch { return null; }
    if (url.length > LIMITS.url) return null;

    const category = CATEGORIES.includes(entry.category) ? entry.category : "Other";
    const notes = asText(entry.notes).trim().slice(0, LIMITS.notes);
    const favorite = entry.favorite === true;
    const createdAt = Number.isFinite(entry.createdAt) ? entry.createdAt : Date.now();
    const updatedAt = Number.isFinite(entry.updatedAt) ? entry.updatedAt : createdAt;

    return { name, url, contact, pass, category, notes, favorite, createdAt, updatedAt };
}

// Old plain-text items: validated, and always given fresh ids
function loadOldItems() {
    const raw = getOldPlainItems();
    const clean = [];
    raw.forEach((entry, i) => {
        const ok = sanitizeEntry(entry);
        if (ok) clean.push({ id: Date.now() + i, ...ok });
    });
    return { clean, skipped: raw.length - clean.length };
}

// ============================================================
// Encrypted backups (own salt + password, independent of the vault)
// ============================================================
async function encryptBackup(password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(password, salt, PBKDF2_ITERATIONS);
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        encoder.encode(JSON.stringify(items))
    );
    return {
        type: BACKUP_TYPE,
        v: 1,
        iter: PBKDF2_ITERATIONS,
        salt: toBase64(salt),
        iv: toBase64(iv),
        data: toBase64(new Uint8Array(ciphertext))
    };
}

async function decryptBackup(backup, password) {
    if (!validIterations(backup.iter) ||
        typeof backup.salt !== "string" ||
        typeof backup.iv !== "string" ||
        typeof backup.data !== "string") {
        throw new Error("BAD_FORMAT");
    }
    const salt = fromBase64(backup.salt);
    const iv = fromBase64(backup.iv);
    const data = fromBase64(backup.data);
    const key = await deriveKey(password, salt, backup.iter);
    let plaintext;
    try {
        plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, data);
    } catch {
        throw new Error("WRONG_PASSWORD");
    }
    return JSON.parse(decoder.decode(plaintext));
}

// ============================================================
// Lock screen flow
// ============================================================
function getOldPlainItems() {
    try {
        const data = localStorage.getItem(OLD_KEY);
        const parsed = data ? JSON.parse(data) : [];
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

function initLockScreen() {
    const stored = localStorage.getItem(ENCRYPTED_KEY);
    const oldItems = getOldPlainItems();

    if (stored) {
        setupMode = false;
        lockSubtitle.textContent = "Enter your master password to unlock your vault.";
        lockBtn.textContent = "Unlock";
        masterConfirmInput.hidden = true;
        masterStrengthWrap.hidden = true;
        masterStrengthText.textContent = "";
        forgotBtn.hidden = false;
    } else {
        setupMode = true;
        lockSubtitle.textContent = `Create a master password (at least ${MIN_MASTER_LENGTH} characters) to protect your vault.`;
        lockBtn.textContent = "Create vault";
        masterConfirmInput.hidden = false;
        masterStrengthWrap.hidden = false;
        forgotBtn.hidden = true;
        if (oldItems.length > 0) {
            migrationNote.hidden = false;
            migrationNote.textContent =
                `We found ${oldItems.length} account(s) from the old version. ` +
                "They will be encrypted with your new master password.";
        }
    }
    masterPassInput.focus();
}

masterPassInput.addEventListener("input", () => {
    if (setupMode) paintStrength(masterStrengthBar, masterStrengthText, masterPassInput.value);
});

lockForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    lockError.hidden = true;
    const password = masterPassInput.value;
    let migrationSkipped = 0;

    lockBtn.disabled = true; // key derivation takes a moment
    const originalText = lockBtn.textContent;
    lockBtn.textContent = setupMode ? "Creating vault…" : "Unlocking…";
    try {
        if (setupMode) {
            if (password.length < MIN_MASTER_LENGTH) {
                throw new Error(`Master password must be at least ${MIN_MASTER_LENGTH} characters.`);
            }
            if (password !== masterConfirmInput.value) {
                throw new Error("Passwords do not match. Try again.");
            }
            vaultSalt = crypto.getRandomValues(new Uint8Array(16));
            vaultIter = PBKDF2_ITERATIONS;
            cryptoKey = await deriveKey(password, vaultSalt, vaultIter);

            const migration = loadOldItems();
            items = migration.clean;
            migrationSkipped = migration.skipped;
            await saveVault();
            // Only delete the old plain copy if nothing was left behind
            if (migrationSkipped === 0) localStorage.removeItem(OLD_KEY);
            toast("Vault created and encrypted");
        } else {
            const stored = JSON.parse(localStorage.getItem(ENCRYPTED_KEY));
            await unlockVault(password, stored);
        }
        masterPassInput.value = "";
        masterConfirmInput.value = "";
        enterApp();
        if (migrationSkipped > 0) {
            toast(`${migrationSkipped} old account(s) could not be migrated — the old copy was kept.`, true);
        }
    } catch (err) {
        lockError.textContent = setupMode
            ? err.message
            : "Wrong master password. Try again.";
        lockError.hidden = false;
    } finally {
        lockBtn.disabled = false;
        lockBtn.textContent = originalText;
    }
});

// ============================================================
// "Forgot password" (erase vault) + change master password
// ============================================================
forgotBtn.addEventListener("click", async () => {
    const ok = await typedConfirmDialog(
        "Erase vault?",
        "This permanently deletes ALL saved accounts from this browser. Without the master password " +
        "they cannot be recovered — you can only restore them afterwards by importing an encrypted backup."
    );
    if (!ok) return;
    localStorage.removeItem(ENCRYPTED_KEY);
    masterPassInput.value = "";
    masterConfirmInput.value = "";
    lockError.hidden = true;
    initLockScreen();
    toast("Vault erased — create a new one");
});

document.getElementById("change-pass-btn").addEventListener("click", async () => {
    const result = await changePasswordDialog();
    if (!result) return;

    // Verify the current password by decrypting the stored vault with it
    try {
        const stored = JSON.parse(localStorage.getItem(ENCRYPTED_KEY));
        const checkKey = await deriveKey(result.current, vaultSalt, vaultIter);
        await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: fromBase64(stored.iv) },
            checkKey,
            fromBase64(stored.data)
        );
    } catch {
        return toast("Current master password is wrong", true);
    }

    vaultSalt = crypto.getRandomValues(new Uint8Array(16));
    vaultIter = PBKDF2_ITERATIONS;
    cryptoKey = await deriveKey(result.next, vaultSalt, vaultIter);
    if (await saveVault()) toast("Master password changed");
});

function enterApp() {
    lockScreen.hidden = true;
    app.hidden = false;
    render();
    resetAutoLock();
}

function lockVault(showMessage) {
    if (!modalBackdrop.hidden) closeModal(false);
    cryptoKey = null;
    items = [];
    visiblePasswords.clear();
    visibleTimers.forEach((t) => clearTimeout(t));
    visibleTimers.clear();
    editingId = null;
    listEl.innerHTML = "";
    vaultForm.reset();
    searchInput.value = "";
    app.hidden = true;
    lockScreen.hidden = false;
    clearTimeout(autoLockTimer);
    clearTimeout(autoLockWarnTimer);
    initLockScreen();
    if (showMessage) toast("Vault locked");
}

document.getElementById("lock-now").addEventListener("click", () => lockVault(true));

function resetAutoLock() {
    clearTimeout(autoLockTimer);
    clearTimeout(autoLockWarnTimer);
    if (!app.hidden) {
        autoLockWarnTimer = setTimeout(
            () => toast("Vault will lock in 30 seconds — move or type to stay unlocked"),
            AUTO_LOCK_MS - 30000
        );
        autoLockTimer = setTimeout(() => lockVault(true), AUTO_LOCK_MS);
    }
}

// Any activity counts, throttled so mousemove does not churn timers
let lastActivityReset = 0;
function onActivity() {
    const now = Date.now();
    if (now - lastActivityReset < 5000) return;
    lastActivityReset = now;
    resetAutoLock();
}
["click", "keydown", "scroll", "touchstart", "mousemove"].forEach((evt) =>
    document.addEventListener(evt, onActivity, { passive: true })
);

// ============================================================
// Add / edit accounts
// ============================================================
function normalizeUrl(value) {
    let url = value.trim();
    if (!/^https?:\/\//i.test(url)) url = "https://" + url;
    const parsed = new URL(url); // throws if invalid
    if (!parsed.hostname.includes(".")) throw new Error("Invalid URL");
    return parsed.href;
}

function isValidContact(value) {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    const phoneRegex = /^\+?[0-9\s-]{8,15}$/;
    return emailRegex.test(value) || phoneRegex.test(value);
}

function showFormError(message, input) {
    formError.textContent = message;
    formError.hidden = false;
    [nameInput, urlInput, contactInput, passInput].forEach((el) =>
        el.classList.toggle("invalid", el === input)
    );
    if (input) input.focus();
}

vaultForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    formError.hidden = true;

    const name = nameInput.value.trim();
    const contact = contactInput.value.trim();
    const pass = passInput.value;
    const category = CATEGORIES.includes(categoryInput.value) ? categoryInput.value : "Other";
    const notes = notesInput.value.trim().slice(0, LIMITS.notes);

    if (!name) return showFormError("Please enter the site name.", nameInput);

    let url;
    try {
        url = normalizeUrl(urlInput.value);
    } catch {
        return showFormError("Please enter a valid URL, e.g. gmail.com", urlInput);
    }
    if (!isValidContact(contact)) {
        return showFormError("Please enter a valid email or phone number.", contactInput);
    }
    if (!pass) return showFormError("Please enter a password.", passInput);

    [nameInput, urlInput, contactInput, passInput].forEach((el) =>
        el.classList.remove("invalid")
    );

    const now = Date.now();
    if (editingId !== null) {
        const item = items.find((i) => i.id === editingId);
        Object.assign(item, { name, url, contact, pass, category, notes, updatedAt: now });
        toast("Account updated");
    } else {
        const duplicate = items.some((i) =>
            i.name.toLowerCase() === name.toLowerCase() &&
            i.contact.toLowerCase() === contact.toLowerCase()
        );
        if (duplicate) {
            const ok = await confirmDialog(
                "Account already exists",
                `You already have "${name}" with this email/phone. Add it again anyway?`
            );
            if (!ok) return;
        }
        items.unshift({
            id: now, name, url, contact, pass, category, notes,
            favorite: false, createdAt: now, updatedAt: now
        });
        toast("Account added");
    }

    await saveVault();
    stopEditing();
    vaultForm.reset();
    updateStrength("");
    render();
    nameInput.focus();
});

function startEditing(item) {
    editingId = item.id;
    formError.hidden = true;
    [nameInput, urlInput, contactInput, passInput].forEach((el) => el.classList.remove("invalid"));
    nameInput.value = item.name;
    urlInput.value = item.url;
    contactInput.value = item.contact;
    passInput.value = item.pass;
    categoryInput.value = CATEGORIES.includes(item.category) ? item.category : "Other";
    notesInput.value = item.notes || "";
    passInput.type = "password";
    formTitle.textContent = "Edit account";
    submitBtn.textContent = "Save changes";
    cancelEditBtn.hidden = false;
    updateStrength(item.pass);
    window.scrollTo({ top: 0, behavior: "smooth" });
    nameInput.focus();
}

function stopEditing() {
    editingId = null;
    formTitle.textContent = "Add account";
    submitBtn.textContent = "Add account";
    cancelEditBtn.hidden = true;
}

cancelEditBtn.addEventListener("click", () => {
    stopEditing();
    vaultForm.reset();
    updateStrength("");
    formError.hidden = true;
});

// ============================================================
// Password tools: show/hide, generator, strength meter
// ============================================================
const togglePassBtn = document.getElementById("toggle-pass");
togglePassBtn.innerHTML = ICONS.eye;
togglePassBtn.addEventListener("click", () => {
    const show = passInput.type === "password";
    passInput.type = show ? "text" : "password";
    togglePassBtn.innerHTML = show ? ICONS.eyeOff : ICONS.eye;
});

// Rejection sampling: no modulo bias
function randomPassword(length, withSymbols) {
    const base = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    const chars = withSymbols ? base + "!@#$%&*?" : base;
    const max = Math.floor(256 / chars.length) * chars.length;

    for (let attempt = 0; attempt < 20; attempt++) {
        const out = [];
        while (out.length < length) {
            const buf = crypto.getRandomValues(new Uint8Array(length * 2));
            for (const b of buf) {
                if (b < max && out.length < length) out.push(chars[b % chars.length]);
            }
        }
        const password = out.join("");
        // Guarantee at least one of each character class
        const ok = /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password) &&
            (!withSymbols || /[^A-Za-z0-9]/.test(password));
        if (ok) return password;
    }
    return randomPassword(length, withSymbols);
}

document.getElementById("generate-pass").addEventListener("click", () => {
    passInput.value = randomPassword(Number(genLength.value) || 16, genSymbols.checked);
    passInput.type = "text";
    togglePassBtn.innerHTML = ICONS.eyeOff;
    updateStrength(passInput.value);
    toast("Strong password generated");
});

passInput.addEventListener("input", () => updateStrength(passInput.value));

function strengthScore(password) {
    let score = 0;
    if (password.length >= 8) score++;
    if (password.length >= 12) score++;
    if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score++;
    if (/\d/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;
    return score;
}

function strengthLevel(password) {
    const score = strengthScore(password);

    const levels = [
        { width: "0%", cls: "", label: "" },
        { width: "20%", cls: "weak", label: "Very weak" },
        { width: "40%", cls: "weak", label: "Weak" },
        { width: "60%", cls: "medium", label: "Medium" },
        { width: "80%", cls: "strong", label: "Strong" },
        { width: "100%", cls: "strong", label: "Very strong" }
    ];
    return password ? levels[score] : levels[0];
}

function paintStrength(bar, text, password) {
    const level = strengthLevel(password);
    bar.style.width = level.width;
    bar.className = level.cls;
    text.textContent = level.label;
}

function updateStrength(password) {
    paintStrength(strengthBar, strengthText, password);
}

// ============================================================
// Rendering the list
// ============================================================
// Escapes text for HTML content AND quoted attribute values
function escapeHtml(text) {
    return String(text).replace(/[&<>"']/g, (c) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
}

// Only http(s) links are ever clickable
function safeHref(url) {
    return /^https?:\/\//i.test(url) ? url : "#";
}

function domainOf(url) {
    try { return new URL(url).hostname.replace(/^www\./, ""); }
    catch { return url; }
}

function render() {
    const query = searchInput.value.trim().toLowerCase();
    const categoryFilter = filterCategory.value;
    let visible = items.filter((item) => {
        if (categoryFilter === "Favorites" && !item.favorite) return false;
        if (categoryFilter !== "All" && categoryFilter !== "Favorites" && (item.category || "Other") !== categoryFilter) return false;
        return [item.name, item.url, item.contact, item.category || "", item.notes || ""]
            .join(" ").toLowerCase().includes(query);
    });

    const by = {
        recent: (a, b) => (b.createdAt || b.id) - (a.createdAt || a.id),
        updated: (a, b) => (b.updatedAt || b.id) - (a.updatedAt || a.id),
        name: (a, b) => a.name.localeCompare(b.name)
    }[sortSelect.value] || (() => 0);
    // Favorites always float to the top, then the chosen sort applies
    visible = [...visible].sort((a, b) =>
        (Number(b.favorite === true) - Number(a.favorite === true)) || by(a, b)
    );

    const favorites = items.filter((i) => i.favorite).length;
    vaultStats.textContent =
        `${items.length} account${items.length === 1 ? "" : "s"} saved` +
        (favorites ? ` · ${favorites} favorite${favorites === 1 ? "" : "s"}` : "") +
        (query || categoryFilter !== "All" ? ` · ${visible.length} shown` : "");

    emptyState.hidden = visible.length > 0;
    if (visible.length === 0) {
        emptyState.querySelector(".empty-title").textContent =
            items.length === 0 ? "No accounts yet" : "No results";
        emptyState.querySelector(".muted").textContent =
            items.length === 0
                ? "Add your first account with the form above, or import a backup file."
                : "Try a different search or category.";
    }

    const reusedPasswords = new Set(
        items.filter((i, idx) => items.findIndex((j) => j.pass === i.pass) !== idx)
            .map((i) => i.pass)
    );

    listEl.innerHTML = visible.map((item) => {
        const hasUrl = Boolean(item.url);
        const domain = hasUrl ? domainOf(item.url) : "";
        const shown = visiblePasswords.has(item.id);
        const category = CATEGORIES.includes(item.category) ? item.category : "Other";
        const date = item.updatedAt || item.createdAt;
        return `
        <li class="entry" data-id="${escapeHtml(item.id)}">
            <div class="avatar">
                ${!hasUrl
                    ? escapeHtml(([...item.name][0] || "?").toUpperCase())
                    : `<img src="https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64"
                     alt="" loading="lazy"
                     data-letter="${escapeHtml(([...item.name][0] || "?").toUpperCase())}">`}
            </div>
            <div class="entry-info">
                ${!hasUrl
                    ? `<span class="entry-name">${escapeHtml(item.name)}</span>`
                    : `<a class="entry-name" href="${escapeHtml(safeHref(item.url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(item.name)}</a>`}
                <span class="entry-meta">
                    ${domain ? `<span class="entry-domain">${escapeHtml(domain)}</span>` : ""}
                    <span class="category-badge">${escapeHtml(category)}</span>
                    ${strengthScore(item.pass) <= 2 ? '<span class="health-badge weak">Weak password</span>' : ""}
                    ${reusedPasswords.has(item.pass) ? '<span class="health-badge reused">Reused password</span>' : ""}
                </span>
                <span class="entry-contact" title="${escapeHtml(item.contact)}">${escapeHtml(item.contact)}</span>
                <span class="entry-pass">${shown ? escapeHtml(item.pass) : "••••••••••"}</span>
                ${item.notes ? `<span class="entry-notes">${escapeHtml(item.notes)}</span>` : ""}
                ${date ? `<span class="entry-date">Updated ${new Date(date).toLocaleDateString()}</span>` : ""}
            </div>
            <div class="entry-actions">
                <button class="icon-btn favorite${item.favorite ? " active" : ""}" data-action="favorite" title="${item.favorite ? "Remove from favorites" : "Add to favorites"}" aria-label="Toggle favorite">${item.favorite ? ICONS.starFilled : ICONS.star}</button>
                <button class="icon-btn" data-action="toggle" title="${shown ? "Hide" : "Show"} password" aria-label="Show or hide password">${shown ? ICONS.eyeOff : ICONS.eye}</button>
                <button class="icon-btn" data-action="copy-pass" title="Copy password" aria-label="Copy password">${ICONS.copy}</button>
                <button class="icon-btn" data-action="copy-contact" title="Copy email / phone" aria-label="Copy email or phone">${ICONS.copy}</button>
                <button class="icon-btn" data-action="edit" title="Edit" aria-label="Edit account">${ICONS.edit}</button>
                <button class="icon-btn danger" data-action="delete" title="Delete" aria-label="Delete account">${ICONS.trash}</button>
            </div>
        </li>`;
    }).join("");
}

searchInput.addEventListener("input", render);
sortSelect.addEventListener("change", render);
filterCategory.addEventListener("change", render);

// Ctrl/Cmd+K jumps to search
document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && !app.hidden) {
        e.preventDefault();
        searchInput.focus();
        searchInput.select();
    }
});

// Favicon failed to load -> show the first letter (no inline handlers, CSP-friendly)
listEl.addEventListener("error", (event) => {
    const img = event.target;
    if (img.tagName === "IMG") {
        img.replaceWith(document.createTextNode(img.dataset.letter || "?"));
    }
}, true);

// One listener for all entry buttons (event delegation)
listEl.addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const id = Number(button.closest(".entry").dataset.id);
    const item = items.find((i) => i.id === id);
    if (!item) return;

    const action = button.dataset.action;
    if (action === "toggle") {
        if (visiblePasswords.has(id)) {
            visiblePasswords.delete(id);
            clearTimeout(visibleTimers.get(id));
            visibleTimers.delete(id);
        } else {
            visiblePasswords.add(id);
            // Auto-hide again after a few seconds
            visibleTimers.set(id, setTimeout(() => {
                visiblePasswords.delete(id);
                visibleTimers.delete(id);
                render();
            }, AUTO_HIDE_MS));
        }
        render();
    } else if (action === "copy-pass") {
        await copyToClipboard(item.pass, "Password copied");
    } else if (action === "copy-contact") {
        await copyToClipboard(item.contact, "Email / phone copied");
    } else if (action === "favorite") {
        item.favorite = !item.favorite;
        item.updatedAt = Date.now();
        await saveVault();
        render();
    } else if (action === "edit") {
        startEditing(item);
    } else if (action === "delete") {
        const ok = await confirmDialog(
            "Delete account?",
            `"${item.name}" will be removed from your vault. This cannot be undone.`
        );
        if (!ok) return;
        items = items.filter((i) => i.id !== id);
        visiblePasswords.delete(id);
        clearTimeout(visibleTimers.get(id));
        visibleTimers.delete(id);
        if (editingId === id) { stopEditing(); vaultForm.reset(); }
        await saveVault();
        render();
        toast("Account deleted");
    }
});

async function copyToClipboard(text, message) {
    try {
        await navigator.clipboard.writeText(text);
        toast(message);
        // Clear the clipboard after 30 seconds for safety
        setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
    } catch {
        toast("Copy failed — your browser blocked it", true);
    }
}

// ============================================================
// Password health check: weak, reused and old passwords
// ============================================================
const OLD_PASSWORD_MS = 180 * 24 * 60 * 60 * 1000; // 6 months

function analyzeHealth() {
    const byPassword = new Map();
    items.forEach((item) => {
        if (!byPassword.has(item.pass)) byPassword.set(item.pass, []);
        byPassword.get(item.pass).push(item);
    });
    const reused = [...byPassword.values()].filter((group) => group.length > 1);
    const weak = items.filter((item) => strengthScore(item.pass) <= 2);
    const old = items.filter((item) =>
        Date.now() - (item.updatedAt || item.createdAt || Date.now()) > OLD_PASSWORD_MS
    );
    const reusedCount = reused.reduce((n, group) => n + group.length, 0);
    let score = 100 - weak.length * 15 - reusedCount * 10 - old.length * 3;
    if (weak.length > 0 || reusedCount > 0) score = Math.min(score, 89);
    if (items.length === 0) score = 100;
    score = Math.max(0, Math.min(100, score));
    return { reused, weak, old, score };
}

function healthSection(title, entries, emptyText) {
    if (entries.length === 0) {
        return `<h4>${title}</h4><p class="muted health-ok">${emptyText}</p>`;
    }
    const rows = entries.map((item) =>
        `<button type="button" class="health-item" data-health-edit="${escapeHtml(item.id)}">
            <span>${escapeHtml(item.name)}</span><span class="muted">Edit</span>
        </button>`
    ).join("");
    return `<h4>${title} (${entries.length})</h4><div class="health-list">${rows}</div>`;
}

function openHealthCheck() {
    const { reused, weak, old, score } = analyzeHealth();
    const reusedFlat = reused.flat();
    const verdict = items.length === 0 ? "No accounts yet — add some first."
        : score >= 90 ? "Excellent — your passwords look strong."
        : score >= 70 ? "Good, but a few passwords need attention."
        : score >= 40 ? "Risky — fix the passwords below."
        : "Danger — change these passwords as soon as possible.";
    const scoreClass = score >= 70 ? "strong" : score >= 40 ? "medium" : "weak";

    healthContent.innerHTML = `
        <div class="health-score ${scoreClass}">${score}<small>/100</small></div>
        <p class="muted" style="text-align:center">${verdict}</p>
        ${healthSection("Weak passwords", weak, "No weak passwords.")}
        ${healthSection("Reused passwords", reusedFlat, "No password is used twice.")}
        ${healthSection("Not changed in 6+ months", old, "All passwords are recent.")}
        <p class="muted health-tip">Tip: click an account to edit it, then use Generate for a strong, unique password.</p>`;
    healthBackdrop.hidden = false;
    document.getElementById("health-close").focus();
}

document.getElementById("health-btn").addEventListener("click", openHealthCheck);
document.getElementById("health-close").addEventListener("click", () => {
    healthBackdrop.hidden = true;
});
healthBackdrop.addEventListener("click", (e) => {
    if (e.target === healthBackdrop) healthBackdrop.hidden = true;
});
document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !healthBackdrop.hidden) healthBackdrop.hidden = true;
});
healthContent.addEventListener("click", (e) => {
    const button = e.target.closest("button[data-health-edit]");
    if (!button) return;
    const item = items.find((i) => i.id === Number(button.dataset.healthEdit));
    if (!item) return;
    healthBackdrop.hidden = true;
    startEditing(item);
});

// ============================================================
// Export / import backup
// ============================================================
document.getElementById("export-btn").addEventListener("click", async () => {
    if (items.length === 0) return toast("Nothing to export yet", true);
    const password = await passwordDialog(
        "Export encrypted backup",
        `Choose a password for this backup file (at least ${MIN_BACKUP_PASSWORD_LENGTH} characters). ` +
        "You will need it to import the file. If you forget it, the backup cannot be opened.",
        true
    );
    if (!password) return;

    try {
        toast("Encrypting backup…");
        const backup = await encryptBackup(password);
        const blob = new Blob([JSON.stringify(backup)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = `keyhaven-backup-${new Date().toISOString().slice(0, 10)}.json`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        toast("Encrypted backup downloaded");
    } catch {
        toast("Export failed", true);
    }
});

document.getElementById("import-file").addEventListener("change", async (event) => {
    const file = event.target.files[0];
    event.target.value = "";
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) return toast("Import failed — file is too large", true);

    try {
        let imported = JSON.parse(await file.text());

        // Auto-backup file -> restore the whole encrypted vault, then unlock again
        if (imported && imported.type === "keyhaven-vault-file" && imported.vault) {
            localStorage.setItem(ENCRYPTED_KEY, JSON.stringify(imported.vault));
            toast("Vault restored — unlock with your master password");
            setTimeout(() => location.reload(), 1200);
            return;
        }

        // Encrypted backup -> ask for its password (old plain backups are still accepted)
        if (imported && !Array.isArray(imported) && imported.type === BACKUP_TYPE) {
            const password = await passwordDialog(
                "Encrypted backup",
                "Enter the password you chose when you exported this backup."
            );
            if (!password) return;
            toast("Decrypting backup…");
            imported = await decryptBackup(imported, password);
        }
        if (!Array.isArray(imported)) throw new Error("BAD_FORMAT");

        let added = 0;
        let skipped = 0;
        // Reverse so the imported order is preserved after unshifting
        for (const entry of [...imported].reverse()) {
            const clean = sanitizeEntry(entry);
            if (!clean) { skipped++; continue; }
            const duplicate = items.some((i) =>
                i.name.toLowerCase() === clean.name.toLowerCase() &&
                i.contact.toLowerCase() === clean.contact.toLowerCase()
            );
            if (duplicate) continue;
            items.unshift({ id: Date.now() + added, ...clean });
            added++;
        }
        await saveVault();
        render();
        let message = added ? `Imported ${added} account(s)` : "No new accounts in that file";
        if (skipped) message += ` · ${skipped} invalid entr${skipped === 1 ? "y" : "ies"} skipped`;
        toast(message);
    } catch (err) {
        toast(err.message === "WRONG_PASSWORD"
            ? "Wrong backup password"
            : "Import failed — invalid backup file", true);
    }
});

// ============================================================
// Confirm modal + toasts + theme
// ============================================================
const modalBackdrop = document.getElementById("modal-backdrop");
const modalTitle = document.getElementById("modal-title");
const modalText = document.getElementById("modal-text");
const modalInputCurrent = document.getElementById("modal-input-current");
const modalInput = document.getElementById("modal-input");
const modalInputConfirm = document.getElementById("modal-input-confirm");
const modalError = document.getElementById("modal-error");
const modalConfirmBtn = document.getElementById("modal-confirm");
let modalResolve = null;
let modalMode = "confirm"; // confirm | password | password-confirm | type-confirm | change-password
let lastFocused = null;

function openModal(title, text, mode) {
    modalMode = mode;
    lastFocused = document.activeElement;
    modalTitle.textContent = title;
    modalText.textContent = text;
    modalError.hidden = true;
    modalInputCurrent.value = "";
    modalInput.value = "";
    modalInputConfirm.value = "";
    modalInputCurrent.hidden = mode !== "change-password";
    modalInput.hidden = mode === "confirm";
    modalInput.type = mode === "type-confirm" ? "text" : "password";
    modalInput.placeholder =
        mode === "type-confirm" ? "Type DELETE to confirm" :
        mode === "change-password" ? "New master password" : "Backup password";
    modalInput.autocomplete = mode === "type-confirm" ? "off" : "new-password";
    modalInputConfirm.hidden = !(mode === "password-confirm" || mode === "change-password");
    modalInputConfirm.placeholder =
        mode === "change-password" ? "Confirm new master password" : "Confirm backup password";
    modalBackdrop.hidden = false;
    const first = [modalInputCurrent, modalInput].find((el) => !el.hidden);
    (first || modalConfirmBtn).focus();
    return new Promise((resolve) => { modalResolve = resolve; });
}
function confirmDialog(title, text) {
    return openModal(title, text, "confirm");
}
// Resolves to the typed password, or false if the user cancelled
function passwordDialog(title, text, withConfirm = false) {
    return openModal(title, text, withConfirm ? "password-confirm" : "password");
}
// Resolves to true only if the user typed DELETE
function typedConfirmDialog(title, text) {
    return openModal(title, text, "type-confirm");
}
// Resolves to { current, next }, or false if the user cancelled
function changePasswordDialog() {
    return openModal(
        "Change master password",
        `Enter your current master password, then choose a new one (at least ${MIN_MASTER_LENGTH} characters). ` +
        "Your accounts stay the same — only the password that unlocks them changes.",
        "change-password"
    );
}
function closeModal(result) {
    modalBackdrop.hidden = true;
    modalInputCurrent.value = "";
    modalInput.value = "";
    modalInputConfirm.value = "";
    if (modalResolve) modalResolve(result);
    modalResolve = null;
    if (lastFocused) lastFocused.focus();
}
function showModalError(message) {
    modalError.textContent = message;
    modalError.hidden = false;
}
function submitModal() {
    if (modalMode === "confirm") return closeModal(true);
    const value = modalInput.value;
    if (modalMode === "type-confirm") {
        if (value.trim() !== "DELETE") return showModalError("Type DELETE (capital letters) to confirm.");
        return closeModal(true);
    }
    if (modalMode === "change-password") {
        if (!modalInputCurrent.value) return showModalError("Please enter your current master password.");
        if (value.length < MIN_MASTER_LENGTH) {
            return showModalError(`New password must be at least ${MIN_MASTER_LENGTH} characters.`);
        }
        if (value !== modalInputConfirm.value) return showModalError("Passwords do not match.");
        return closeModal({ current: modalInputCurrent.value, next: value });
    }
    if (modalMode === "password-confirm") {
        if (value.length < MIN_BACKUP_PASSWORD_LENGTH) {
            return showModalError(`Password must be at least ${MIN_BACKUP_PASSWORD_LENGTH} characters.`);
        }
        if (value !== modalInputConfirm.value) {
            return showModalError("Passwords do not match.");
        }
    } else if (!value) {
        return showModalError("Please enter the password.");
    }
    closeModal(value);
}
modalConfirmBtn.addEventListener("click", submitModal);
document.getElementById("modal-cancel").addEventListener("click", () => closeModal(false));
[modalInputCurrent, modalInput, modalInputConfirm].forEach((el) =>
    el.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); submitModal(); }
    })
);
document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !modalBackdrop.hidden) closeModal(false);
});
modalBackdrop.addEventListener("click", (e) => {
    if (e.target === modalBackdrop) closeModal(false);
});
// Keep Tab focus inside the modal while it is open
modalBackdrop.addEventListener("keydown", (e) => {
    if (e.key !== "Tab") return;
    const focusables = [...modalBackdrop.querySelectorAll("button, input")]
        .filter((el) => !el.hidden && el.offsetParent !== null);
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
    }
});

function toast(message, isError = false) {
    const el = document.createElement("div");
    el.className = "toast" + (isError ? " error" : "");
    el.textContent = message;
    document.getElementById("toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3200);
}

const themeToggle = document.getElementById("theme-toggle");
function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    themeToggle.innerHTML = theme === "dark" ? ICONS.sun : ICONS.moon;
    localStorage.setItem(THEME_KEY, theme);
}
themeToggle.addEventListener("click", () => {
    applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
});
// First run: follow the system preference
applyTheme(
    localStorage.getItem(THEME_KEY) ||
    (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
);

// ----- Start -----
initLockScreen();

/*
    ============================================
    PROJECT     : KeyHaven — Password Vault
    CREATED BY  : Youssef El-Ghaba
    GITHUB      : github.com/SENPAI99961
    VERSION     : 1.0
    DATE        : 2026-12-18
    LICENSE     : MIT
    ============================================
*/


// ============================================================
// Auto-backup to a file on the PC (survives clearing browser data)
// The file holds the already-encrypted vault, so it is safe on disk.
// ============================================================
const autoBackupBtn = document.getElementById("autobackup-btn");
let autoBackupHandle = null;

function idbOpen() {
    return new Promise((resolve, reject) => {
        const req = indexedDB.open("keyhaven", 1);
        req.onupgradeneeded = () => req.result.createObjectStore("handles");
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
    });
}
async function idbSet(key, value) {
    const db = await idbOpen();
    return new Promise((resolve, reject) => {
        const tx = db.transaction("handles", "readwrite");
        tx.objectStore("handles").put(value, key);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
    });
}
async function idbGet(key) {
    const db = await idbOpen();
    return new Promise((resolve, reject) => {
        const req = db.transaction("handles").objectStore("handles").get(key);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => reject(req.error);
    });
}

async function writeAutoBackup() {
    if (!autoBackupHandle) return;
    try {
        const raw = localStorage.getItem(ENCRYPTED_KEY);
        if (!raw) return;
        const writable = await autoBackupHandle.createWritable();
        await writable.write(JSON.stringify({
            type: "keyhaven-vault-file",
            savedAt: new Date().toISOString(),
            vault: JSON.parse(raw)
        }));
        await writable.close();
    } catch { /* permission lost; user can re-enable with the button */ }
}

async function refreshAutoBackupBtn() {
    if (!autoBackupBtn) return;
    if (!window.showSaveFilePicker) {
        autoBackupBtn.textContent = "Auto-backup (not supported here)";
        autoBackupBtn.disabled = true;
        return;
    }
    try { autoBackupHandle = await idbGet("autoBackupFile"); } catch { autoBackupHandle = null; }
    autoBackupBtn.textContent = autoBackupHandle
        ? "Auto-backup: ON (" + autoBackupHandle.name + ")"
        : "Auto-backup to file";
}

if (autoBackupBtn) {
    autoBackupBtn.addEventListener("click", async () => {
        if (!window.showSaveFilePicker) return toast("Use Brave or Chrome for auto-backup", true);
        try {
            if (autoBackupHandle) {
                const perm = await autoBackupHandle.requestPermission({ mode: "readwrite" });
                if (perm !== "granted") return toast("Permission denied", true);
            } else {
                autoBackupHandle = await window.showSaveFilePicker({
                    suggestedName: "keyhaven-vault.json",
                    types: [{ description: "KeyHaven vault file", accept: { "application/json": [".json"] } }]
                });
                await idbSet("autoBackupFile", autoBackupHandle);
            }
            await writeAutoBackup();
            await refreshAutoBackupBtn();
            toast("Auto-backup is on — every change is saved to that file");
        } catch (err) {
            if (err.name !== "AbortError") toast("Could not set up auto-backup", true);
        }
    });
    refreshAutoBackupBtn();
}

// PWA: register service worker so KeyHaven can be installed as an app
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("sw.js").catch(() => {});
  });
}

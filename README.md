<div align="center">

<img src="icon.png" alt="Keyhaven icon" width="120">

# Keyhaven

**A private password vault that runs entirely in your browser.**

No account. No server. Your passwords are encrypted on your own device
and never leave it.

</div>

## Features

- **Master password** — one password unlocks the whole vault, with a
  strength meter when you create or change it
- **Strong encryption** — AES-256-GCM through the Web Crypto API, with
  the key derived from your master password using PBKDF2-SHA256
  (600,000 iterations)
- **Password health check** — a score out of 100, with lists of weak,
  reused, and old passwords so you know what to fix first
- **Password generator** — 8, 12, 16, 20, or 24 characters, with or
  without symbols
- **Organised accounts** — categories (Social, Email, Banking, Shopping,
  Work, Entertainment, AI, Gaming, and more), favourites, and notes
- **Fast search** — filter by category, sort by name or last update,
  and press `Ctrl+K` to jump straight to search
- **Encrypted backup** — export your vault to a file protected by its
  own password, and import it back on another device
- **Auto-lock** — the vault locks itself after inactivity, with a
  warning before it does
- **Dark and light mode**, following your system theme on first use
- **Duplicate warning** when you add an account that already exists

## How to use

1. Download or clone this repository.
2. Open `index.html` in your browser.
3. Create a master password — this is the only password you need to
   remember. If you forget it, your vault cannot be recovered.
4. Add your accounts, and export an encrypted backup from time to time
   to keep somewhere safe.

> Your data is stored in your browser's local storage, tied to the
> location you open the app from. If you move the files to a new
> folder or address, export a backup first and import it in the new
> location.

## Security notes

- Everything runs locally. There is no backend, no tracking, and no
  network request carrying your data.
- The master password itself is never stored; only the encrypted vault
  is saved.
- Backups are encrypted with a separate password you choose at export
  time.
- Keep your backup file private and never commit it to a repository —
  the included `.gitignore` already excludes backup files.

## Built with

- HTML
- CSS
- JavaScript (Web Crypto API, localStorage)

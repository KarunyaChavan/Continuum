# Continuum UI

This folder contains the React + Tauri UI for Continuum.

## Prerequisites

- Node.js 20 or newer
- Rust stable toolchain
- Tauri prerequisites for Windows

## Setup

Install dependencies once:

```bash
cd web
npm install
```

## Run

Start the frontend and Tauri desktop shell together:

```bash
cd web
npx tauri dev
```

Build the web UI only:

```bash
cd web
npm run build
```

## Notes

- The frontend uses `@tauri-apps/api/core` to invoke Rust commands.
- Generated folders such as `src-tauri/target`, `src-tauri/gen`, and `src-tauri.backup` are ignored by git.

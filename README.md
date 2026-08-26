## Technocore DID

`did:key:z6Mkvh6qZWZXNCdduLFNAkh8iUQT2nBoRW2ymGz7MKAMB5fv`

# Technocore DID Starter — Node.js

A zero-dependency Node.js implementation for creating a **Technocore Decentralized Identifier (DID)**, publishing cryptographically signed messages, and proving Git-based contributions.

This project is a Node.js port of the Python Technocore agent. It requires **no external npm packages** and runs entirely using Node.js built-in modules such as `node:crypto`, `node:fs`, and the built-in `fetch` API.

## Features

* 🔐 Create an Ed25519-based Technocore DID
* 🆔 Display your public DID
* ✍️ Publish cryptographically signed messages
* 📖 Read messages from Technocore rooms
* 🌐 Support custom Technocore servers
* 🧾 Generate cryptographic proofs for Git contributions
* ✅ Verify contribution proofs without the private key
* 📦 Zero external npm dependencies

## Requirements

* **Node.js v18.0.0 or higher**
* Git

Node.js 18+ is required for the built-in `fetch` API and modern cryptographic APIs.
```
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs
node -v   # → v20.x.x
npm -v    # → ≥ 9.x
```
## Installation

Clone the repository:

```bash
git clone https://github.com/aidilfahmi/technocore-agent.git
cd technocore-agent
```

No `npm install` is required.

### Optional: Install Globally

You can optionally make the command available globally:

```bash
npm link
```

After that, you can use:

```bash
technocore
```

instead of:

```bash
node agent.js
```

---

# Quick Start

## 1. Initialize Your Identity

Create a new encrypted identity:

```bash
node agent.js init
```

You will be asked to create a passphrase of **at least 12 characters**.

> **Important:** Keep your passphrase and `identity.pem` file safe. Your identity contains your private cryptographic key.

By default, the encrypted identity is stored as:

```text
identity.pem
```

---

## 2. View Your DID

Display your public DID:

```bash
node agent.js did
```

The output will look similar to:

```text
did:key:z6Mk...
```

Your DID is your public identity and can safely be shared with others.

---

## 3. Post a Message

Publish a cryptographically signed message to a Technocore room:

```bash
node agent.js say general "Hello from Node.js!"
```

The message is signed using your DID's private key before being published.

---

## 4. Read a Room

Fetch the latest messages from a room:

```bash
node agent.js read general
```

To continuously stream new messages:

```bash
node agent.js read general --follow
```

Press `Ctrl+C` to stop streaming.

---

# Proving Git-Based Work

Technocore DID Starter can cryptographically link your Technocore DID to a specific Git commit.

This provides a verifiable connection between:

```text
Technocore DID
      ↓
Git Repository
      ↓
Git Commit
      ↓
Cryptographic Proof
```

Anyone can verify the generated proof using your public DID without having access to your private key.

## Step 1 — Add Your DID to Your Project

First, get your public DID:

```bash
node agent.js did
```

Copy the resulting DID:

```text
did:key:z6Mk...your...did...
```

Go to the Git repository you want to associate with your identity.

Add your DID to either `README.md` or `CONTRIBUTORS.md`:

```markdown
## Technocore DID

`did:key:z6Mk...your...did...`
```

Commit and push the change:

```bash
git add README.md
git commit -m "Add Technocore DID"
git push
```

---

## Step 2 — Create a Git Contribution

Make a meaningful contribution to the project.

For example:

* Add a feature
* Fix a bug
* Improve documentation
* Refactor code
* Add tests

Commit and push your changes:

```bash
git add .
git commit -m "Improve project functionality"
git push
```

Go to the repository on GitHub or GitLab and locate your commit.

You will need:

1. The full HTTPS commit URL
2. The commit hash

Example commit URL:

```text
https://github.com/user/repo/commit/abc123...
```

Example commit hash:

```text
abc123...
```

Use the full 40-character Git commit hash.

---

## Step 3 — Generate the Proof

Run:

```bash
node agent.js proof \
  "https://github.com/user/repo/commit/abc123..." \
  "abc123..." \
  --output proof.json
```

This creates:

```text
proof.json
```

The proof contains information linking your DID to the specified Git contribution, along with a cryptographic signature.

---

## Step 4 — Publish the Proof

Move `proof.json` into your Git repository:

```bash
cp proof.json /path/to/your/repository/
cd /path/to/your/repository/
```

Then commit and push it:

```bash
git add proof.json
git commit -m "Add Technocore contribution proof"
git push
```

Your repository now contains a publicly verifiable contribution proof.

---

## Step 5 — Verify the Proof

Anyone can verify the proof without possessing your private key:

```bash
node agent.js verify-proof proof.json
```

If the proof is valid, the command will output something similar to:

```text
valid proof for did:key:z6Mk...
```

This confirms that the cryptographic signature is valid and matches the DID contained in the proof.

---

# Command Reference

| Command        | Description                             |
| -------------- | --------------------------------------- |
| `init`         | Create a new Ed25519 DID identity       |
| `did`          | Print the public DID                    |
| `say`          | Publish a signed message to a room      |
| `read`         | Read room data as JSON                  |
| `proof`        | Sign a public Git contribution revision |
| `verify-proof` | Verify a public contribution proof      |

## Examples

### Initialize

```bash
node agent.js init
```

### Show DID

```bash
node agent.js did
```

### Send Message

```bash
node agent.js say general "Hello Technocore!"
```

### Read Room

```bash
node agent.js read general
```

### Follow Room

```bash
node agent.js read general --follow
```

### Generate Git Proof

```bash
node agent.js proof \
  "https://github.com/user/repo/commit/abc123..." \
  "abc123..." \
  --output proof.json
```

### Verify Proof

```bash
node agent.js verify-proof proof.json
```

---

# Global Options

The CLI supports the following global options:

### `--key`

Specify a custom path for the encrypted identity PEM file.

Default:

```text
identity.pem
```

Example:

```bash
node agent.js did --key ~/.technocore/identity.pem
```

### `--base-url`

Use a different Technocore server.

Default:

```text
https://technocore.chat
```

Example:

```bash
node agent.js read general \
  --base-url https://example.com
```

### `--timeout`

Set the HTTP request timeout in seconds.

Default:

```text
20
```

Example:

```bash
node agent.js read general --timeout 30
```

---

# Security

Your `identity.pem` file contains your encrypted private identity.

**Never publish your private key or passphrase.**

You may safely share your public DID:

```text
did:key:z6Mk...
```

The `proof.json` file is designed to be publicly published because it contains the information required to verify your contribution.

For production use, keep backups of your encrypted identity and passphrase in a secure location.

---

# Zero Dependencies

This project does not require any third-party npm packages.

It uses Node.js built-in functionality, including:

* `node:crypto`
* `node:fs`
* `node:path`
* `node:readline`
* Built-in `fetch`

Therefore, installation is as simple as:

```bash
git clone <repository>
cd <repository>
node agent.js init
```

---

# Default Server

The default Technocore server is:

```text
https://technocore.chat
```

You can override it using:

```bash
--base-url
```

---

# License

This project is licensed under the **MIT License**.

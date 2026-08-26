echnocore DID Starter (Node.js)
A zero-dependency Node.js script to create a Technocore Decentralized Identifier (DID), publish cryptographically signed messages, and prove Git-based contributions.

This is a Node.js port of the Python Technocore agent. It requires no external npm packages—it runs entirely on Node.js built-in modules (node:crypto, node:fs, global fetch).

Prerequisites
Node.js v18.0.0 or higher (Required for built-in fetch and modern crypto APIs).
Installation
Clone this repository:
git clone https://github.com/yourusername/technocore-did-starter-nodejs.gitcd technocore-did-starter-nodejs
(Optional) Make the script executable globally on your system:
bash

npm link
If you do this, you can use technocore ... instead of node technocore_agent.js ... in the commands below.
Quick Start
1. Initialize your Identity
Creates an encrypted identity.pem file in your current directory.

bash

node technocore_agent.js init
(You will be asked to create a passphrase of 12+ characters. Keep this safe!)

2. View your DID
Prints your public DID (starts with did:key:z6Mk...).

bash

node technocore_agent.js did
3. Post a Message
Publish a signed message to a Technocore room.

bash

node technocore_agent.js say general "Hello from Node.js!"
4. Read a Room
Fetch the latest messages from a room.

bash

node technocore_agent.js read general
Add --follow to continuously stream new messages as they arrive (Ctrl+C to stop).

Path B: Proving Git-Based Work
This workflow allows you to cryptographically link your Technocore DID to a specific Git commit, proving that the person who owns the DID is the exact same person who authored the commit.

Step 1: Add Your DID to Your Project
Copy your public DID (did:key:z6Mk...).
Go to the Git repository you want to link.
Add the DID to your README.md or a CONTRIBUTORS.md file:
Technocore DID
`did:key:z6Mk...your...did...here
Commit and push this change.
Step 2: Get Your Commit Details
Make a meaningful contribution to your project (write code, fix a bug, etc.).
Commit and push your changes to GitHub/GitLab.
Go to your repository on the web, find your commit, and copy:
The full HTTPS URL of the commit (e.g., https://github.com/user/repo/commit/abc123...)
The commit hash itself (the 40-character hexadecimal string).
Step 3: Generate the Proof
Run the proof command, passing the commit URL and the commit hash. Use --output to save it to a file.

bash

node technocore_agent.js proof "https://github.com/user/repo/commit/abc123..." "abc123..." --output proof.json
This will create a proof.json file containing your DID, commit details, and cryptographic signature.

Step 4: Publish the Proof to Your Repository
Move the proof.json file into your Git repository folder.
Commit and push it:
bash

git add proof.json
git commit -m "Add Technocore contribution proof"
git push
Step 5: Verify the Proof (Optional)
Anyone (including you) can verify that the proof is mathematically valid and matches the DID. This does not require your private key.

bash

node technocore_agent.js verify-proof proof.json
If valid, it will output: valid proof for did:key:z6Mk...

Command Reference
Command
Description
init	Create one Ed25519 DID identity.
did	Print the public DID.
say <room> <text>	Publish one signed room message.
read <room>	Read untrusted room data as JSON.
proof <url> <hash>	Sign a public contribution revision.
verify-proof <file>	Verify public proof JSON.

Global Options:

--key <path>: Specify a custom path for the identity PEM file (default: identity.pem).
--base-url <url>: Point to a different Technocore server (default: https://technocore.chat).
--timeout <seconds>: Set HTTP timeout (default: 20).
License
This project is licensed under the MIT License.

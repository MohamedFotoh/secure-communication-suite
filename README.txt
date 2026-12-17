Secure Communication Suite

START HERE ON A MAC

1. Open the folder containing this file, Run.command and requirements.txt.
   In the working copy this folder is called secure-communication-suite. If you
   have the code ZIP, double-click it in Finder to extract the files first.

2. Double-click Run.command. A Terminal window should open. If this is a fresh
   copy, use Python 3.12 or 3.13 and an internet connection for the first setup.
   The launcher creates a private Python environment in this folder. It installs
   the libraries listed in requirements.txt when needed. The menu runs offline.
   If the window does not open, see “Open Terminal yourself” below.

3. Type 1 and press Return. No password or account is needed for this demo.
   Wait while the program creates temporary keys. It prints six numbered steps.
   Look for “Bob read: Meet at 10” and then “Both sessions revoked. Demo passed.”
   The menu returns. The demo's accounts disappear automatically.

4. Type 2 and press Return. Wait for the tests to finish. Each “ok” is a pass.
   Key generation can pause the output. Allow a few minutes. The last lines
   should include “Ran 58 tests” and “OK”. The exact time will vary.
   If you see FAILED or ERROR, save the error text. docs/Test Results.txt
   contains the recorded clean runs and the test names for comparison.

5. Type 5 and press Return to quit. To repeat the demonstration, open the
   same Run.command again. You can present the demo without registering anyone.


OPEN TERMINAL YOURSELF

Press Command and Space together. Type Terminal and press Return. In the new
window, type cd followed by one space. Drag the folder containing Run.command
from Finder onto the window, then press Return. This tells Terminal
where your project is. Type ls and press Return. Look for requirements.txt,
Run.command, secure_suite, tests and docs. Run this line to open the menu.

    bash Run.command

In VS Code, use File > Open Folder and choose the folder that contains
Run.command. Choose Terminal > New Terminal, then run the same command.
If you opened the parent folder and see secure-communication-suite when you
type ls, run cd secure-communication-suite first.

If python3 is missing or too old, install a Python 3.12 or 3.13 release from
https://www.python.org/downloads/macos/ and open a new Terminal window.
If setup fails on a moved copy, keep the original. Extract the code ZIP in
a new folder and start there. A Python environment belongs to one location.


SEND A MESSAGE YOURSELF

Use one computer and one copy of the folder throughout this exercise.
The program starts and stops a local HTTPS service automatically. Each time
you see a number menu, type a number. Inside an account, type the command word.
Press Return after every answer. Use new practice secrets only. Terminal hides
passwords and passphrases as you type, even the dots. This is expected.

1. Create Bob. Select 3 and enter bob for the username. Choose a long account
   password and type it twice. Choose a DIFFERENT long vault passphrase and
   type it twice. The password signs Bob in. The passphrase unlocks his keys.
   Keep both for this exercise. Wait for “Registered”.

2. Copy Bob’s fingerprint. This is the 64-character public code after
   “Your public key fingerprint is”. Select just that code and press Command+C.
   Save it in a temporary note. It can wrap onto a second line. If you lose it,
   select 4, sign in as bob, type fingerprint and enter Bob’s vault passphrase.
   Copy the code and type logout to get back to the main menu.

3. Create Alice. Select 3 again, enter alice and choose her own password and
   separate vault passphrase. Keep her fingerprint too if Bob will reply.
   Existing names stay registered across runs. Use 4 to sign back in later.

4. As Alice, select 4, enter alice and her account password. Type verify.
   Enter bob, then paste Bob’s full fingerprint with Command+V. Wait for
   “Verified fingerprint”. In a real exchange Bob would give you that code
   through a separate trusted channel, for example in person. The command
   check lets Alice check the saved fingerprint against the current one.

5. Type send. Enter bob for the recipient. Type Meet at 10 and press Return.
   Expect “Encrypted message sent to bob”. Type logout. Your message is
   visible on your screen while typing, so use practice text.

6. Select 4. Enter bob and Bob’s account password. Type inbox. Enter Bob’s
   vault passphrase. Expect “From alice: Meet at 10”. Try inbox a second time
   to see “No new messages.” Type history to read the saved message again.
   A wrong passphrase leaves a new message available for another attempt.

7. To reply, Bob must first use verify with alice and Alice’s fingerprint.
   Then use send, enter alice and type the reply. Type logout and sign in
   as Alice to read it. Type logout, then 5 to close the program.


BACKUP AND KEY ROTATION

While signed in as Bob, type backup. Enter the path of an existing private
folder outside this project, for example a new folder named BobBackup in
your Mac home folder. For that example, type ~/BobBackup without quotes.
It saves an encrypted copy of the CURRENT key. Existing files are protected
from overwrite. Save a backup before each rotation and keep the corresponding
passphrase private. A backup contains a key, not the messages or account.

Type rotate to generate a new key. Enter Bob’s account password, then choose
and confirm a vault passphrase for the new key. Keep the old passphrase for
older messages. Copy the new fingerprint. After logout, sign in as Alice.
Her check or send should refuse the changed key. Confirm the new fingerprint
with Bob, use verify again, then send a new message. If Bob used different
vault passphrases, run history once with each one. A warning for the keys
using the other passphrase is expected. There is no passphrase reset.


MANUAL SETUP AND INDIVIDUAL COMMANDS

Use these commands if you prefer to run one task at a time. Start in the
folder with requirements.txt. Copy one line at a time and press Return.
No activation, administrator access or separate server command is needed.

macOS or Linux, first setup on a fresh copy

    python3 --version
    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python -m pip check

macOS or Linux, choose a task after setup

    .venv/bin/python -m secure_suite
    .venv/bin/python -m secure_suite demo
    .venv/bin/python -m secure_suite demo --message "Hello" --show-envelope
    .venv/bin/python -m unittest discover -s tests -v
    .venv/bin/python -m secure_suite register bob
    .venv/bin/python -m secure_suite login bob

Windows PowerShell, after extracting the ZIP and opening the project folder
in File Explorer, type powershell in its address bar and press Enter.
With Python 3.13 installed, run these lines. Use -3.12 for Python 3.12.

    py -3.13 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m pip check
    .\.venv\Scripts\python.exe -m secure_suite

On Windows use the same menu numbers, pressing Enter instead of Return.
The recorded runs used macOS. On Windows 11 with Python 3.13.0 the demo
passed and all 58 tests ran with OK. One test is skipped on Windows because
it checks macOS and Linux file permissions, so the result reads
“OK (skipped=1)”. The Linux steps are provided for portability and have not
been run on Linux.


WHAT TO SHOW DURING THE DEMONSTRATION

The first message uses a public key that Alice checked independently. Her
client encrypts the text and a SHA-256 digest with AES-256-EAX. RSA-OAEP
protects that message’s fresh AES key. The relay accepts only the logged-in
sender and stores an encrypted envelope. Bob’s client checks the envelope
before it displays text. The demo resends the same envelope, changes one
byte in a copy, rotates Bob’s key, then tests both revoked logins.
Use --show-envelope above for a public sample. Command arguments can stay in
shell history. Never use that option with private text.

The relay is a local teaching service on 127.0.0.1. It uses real TLS 1.3 and
temporary certificates. It does not install a system certificate. Both client
profiles and the relay share one computer and OS account. The relay can see
routing information. Sender identity depends on the service. This exercise
is for classroom data and does not provide a public messaging service.


IF SOMETHING GOES WRONG

* “No module named ...” usually means a different Python or folder was used.
  Check that ls shows requirements.txt. Run bash Run.command on a Mac or
  repeat the manual install with the exact .venv interpreter shown above.
* If installation fails, check your internet connection and Python version.
  pip check should say “No broken requirements found.” The project uses
  PyCryptodome 3.23.0, cryptography 51.0.1, SQLite, TLS 1.3 and scrypt.
  Allow memory for the 128 MiB password operation and normal Python overhead.
* If the local service cannot start, use a regular terminal that permits
  loopback connections. No router setup or public port is needed.
* “Authentication failed” can mean an incorrect login or an expired session.
  Five failed checks for one account cause a temporary limit. Wait a full
  minute before retrying. Sign in again after 30 minutes.
* If sending stops, use check and compare the fingerprint with the recipient.
  Only use verify again after independently confirming the current code.
* Practice accounts stay inside the hidden .secure_suite folder in the current
  directory. Keep that folder private. The login and register commands also
  accept --data-dir followed by the same private directory for both users.
  To start over, unpack a new copy and keep the old data safe.
  Never submit .secure_suite, .venv, key backups or personal test messages.

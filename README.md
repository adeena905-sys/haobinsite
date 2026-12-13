# haobinist anonymous chat ♡

1:1 anonymous chat. No login. Flow: fan passcode → pick side (neulbinist / binneulist / no preference) → matched with someone like you.

## Run locally

    npm install
    PASSCODES="your-answer-1,your-answer-2" npm start

Open http://localhost:3000

## Passcode

Set the `PASSCODES` environment variable to a comma-separated list of accepted answers
(e.g. the birthdays in the formats people might type). Input is lowercased and stripped
to letters and digits, so `14/05/1999` and `14-05-1999` both match `14051999`.
The passcode is both birthdays in DDMMYYDDMMYY format: Hao (25/07/00) then Hanbin (13/06/01) = `250700130601`. Separators/spaces are ignored. `PASSCODES` is optional and only adds extra accepted answers.

The check happens on the server, so answers never appear in the page source.

## Matching rules

- neulbinist ↔ neulbinist
- binneulist ↔ binneulist
- no preference ↔ anyone (first person waiting)

Multiple pairs chat at the same time. Messages are relayed live and never stored.

## Deploy on Render

1. Push this folder to a GitHub repo.
2. New → Web Service → connect the repo.
3. Build command: `npm install` · Start command: `npm start`
4. Add environment variable `PASSCODES`.

Note: state is kept in memory, so run a single instance (Render free tier is fine).

## Safety features

- **Rules popup:** shown the first time someone taps Connect (they must agree). Also reopenable from the chat with the Rules button.
- **Skip / Block / Report:** Skip finds a new person. Block means you are never matched with them again (until your session expires). Report logs the reason plus the last few messages you received, blocks them, and temporarily bans anyone reported by 3 different people (1 hour).
- **Reviewing reports:** set `ADMIN_KEY` on Render, then open `/admin/reports?key=YOUR_KEY`. Reports are also written to the server log. Note: Render's free tier wipes files on restart, so check the Render logs for older reports.

## Languages & auto-translate

- The interface is available in English, Japanese and Chinese (dropdown in the top-right; defaults to the phone's language).
- Auto-translate (on by default, toggle in the chat) translates incoming messages into the viewer's chosen language and shows the original underneath. It detects English, Japanese, Chinese (and Korean) automatically.
- Translation uses the free MyMemory service by default (limited daily quota; set `MYMEMORY_EMAIL` to a real email for a higher limit). For better quality and no tight limit, set `GOOGLE_TRANSLATE_KEY` (Google Cloud Translation API key) on Render and it is used instead.

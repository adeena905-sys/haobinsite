# Anonymous Fan Chat ♡

1:1 anonymous chat. No login. Flow: emoji verification → pick side (neulbinist / binneulist / no preference) → matched with someone like you.

## Run locally

    npm install
    npm start

Open http://localhost:3000

## Fan verification

On the verification page people are asked "what are hao & hanbin's representative emojis?" and fill in two boxes (hao and hanbin). Each box must be **hamster or panda** (🐹 or 🐼, or the word in English, Japanese, Chinese or Korean). Any combination counts, for example 🐹🐼, 🐼🐼 or 🐹🐹.

The check happens on the server, so the answers never appear in the page source. Wrong guesses are rate limited (8 per 10 minutes per person). There is nothing to configure on Render for this.

To change the accepted answers, edit the `ANSWERS` list near the top of `server.js`.

## Matching rules

- neulbin ↔ neulbin
- binneul ↔ binneul
- no preference ↔ no preference

People are ONLY matched with someone who picked the exact same option. This is enforced on the server. If nobody matches within 25 seconds (change with the `MATCH_TIMEOUT_SECONDS` environment variable), they see a "no one matches your preference right now" screen and can try again or change preference.

Multiple pairs chat at the same time. Messages are relayed live and never stored.

## Deploy on Render

1. Push this folder to a GitHub repo.
2. New → Web Service → connect the repo.
3. Build command: `npm install` · Start command: `npm start`

Note: state is kept in memory, so run a single instance (Render free tier is fine).

## Safety features

- **Rules popup:** shown the first time someone taps Connect (they must agree). The same text is on the Chat rules page and in the popup you can reopen from the chat.
- **Skip / Block / Report:** Skip finds a new person. Block means you are never matched with them again (until your session expires). Report saves the reason plus the last few messages you received, blocks them, and **notifies you (the owner)**.
- **Automatic ban:** anyone reported by 3 different people in one session is banned for 1 hour.

## Moderation (owner notifications + banning)

Set these on Render (service, then **Environment**, then **Add Environment Variable**):

| name | what it does |
|---|---|
| `ADMIN_KEY` | a long secret password for the admin page (required for `/admin`) |
| `DISCORD_WEBHOOK_URL` | a Discord channel webhook; you get a message for every report |
| `NTFY_TOPIC` | optional: a private topic name for free phone push notifications via the ntfy app |
| `BANNED_IPS` | optional: permanent bans, comma separated (kept even after restarts) |
| `PUBLIC_URL` | optional: your site address, so notifications include a link to `/admin` |

Open `https://YOUR-SITE/admin`, sign in with `ADMIN_KEY`, and you can see every report (reason, note, the last messages) and ban that person's IP for 1 hour, 24 hours, 7 days or permanently, unban, or ban an IP by hand. Banned people are kicked out immediately and can't verify again.

Notes:
- Reports and admin-made bans are saved to files, but **Render's free tier wipes files whenever the site restarts or goes to sleep**. For bans that must last, add the IP to `BANNED_IPS` (the admin page shows each IP).
- Reports store the reported person's IP address so you can ban it. Chats themselves are never saved, only the last few messages attached to a report.
- IP bans are best effort: people can switch networks, and several people can share one IP. The server refuses to ban private/internal addresses so it can never lock everyone out.

## Languages & auto-translate

- The interface is available in English, Japanese, Chinese and Korean (dropdown in the top-right; defaults to the phone's language).
- Auto-translate (on by default, toggle in the chat) translates incoming messages into the viewer's chosen language and shows the original underneath. It detects English, Japanese, Chinese and Korean automatically, and can translate between any of them.
- Translation uses the free MyMemory service by default (limited daily quota; set `MYMEMORY_EMAIL` to a real email for a higher limit). For better quality and no tight limit, set `GOOGLE_TRANSLATE_KEY` (Google Cloud Translation API key) on Render and it is used instead.

## Pages

Landing (title, Verification, Connect, rules) → Verification → Preference (neulbin / binneul / no preference) → Loading (with Cancel) → Chat, or the no-match screen. Connect asks people to verify first if they haven't.

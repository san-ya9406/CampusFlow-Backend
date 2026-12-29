# CampusFlow – Backend v2 (Node API)

Server-side login + ek shared database. Phone, laptop, sab ek hi data dekhte hain.

## Local chalana (kuch setup nahi)
1. `npm install` (sirf Postgres driver `pg` ke liye; local file mode mein ye bhi zaroori nahi)
2. `node server.js`
3. Demo accounts apne-aap ban jaate hain (`admin@campusflow.edu / Admin@2026`, `professor@campusflow.edu / Prof@2026`, `sanya@campusflow.edu / Student@2026`).
4. Data `data/campusflow.json` mein save hota hai. Purani v1 `campusflow.json` apne-aap import ho jaati hai.

## Internet par (Render + Neon) – dekho `../DEPLOY.md`

## Endpoints
| Method | URL | Kaam |
|---|---|---|
| GET | /api/health | server status |
| POST | /api/auth/login | email + password + role -> session token |
| POST | /api/auth/register | student / professor registration (duplicate check server par) |
| POST | /api/auth/reset-password | email + ID se password reset (admin ka nahi) |
| GET | /api/db?since=N | apne role ka data (token chahiye); `since` same ho to `unchanged` |
| POST | /api/ops | badlav bhejna (put / delete), role ke hisaab se allowed ya reject |

## Kaun kya dekh / likh sakta hai
- **Student:** sirf apna profile, apni attendance, apne notifications. Sirf apni ENTRY/EXIT likh sakta hai (din mein ek baar, time server ka).
- **Professor:** sab students ka data dekh sakta hai, apne sessions bana sakta hai, attendance ka status/reason correct kar sakta hai.
- **Admin:** sab kuch. Password kisi API se kabhi nahi jaata ya likha jaata.

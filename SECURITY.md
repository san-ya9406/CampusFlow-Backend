# Security notes (v2)

Ab kya server par hota hai
- Login/password check server par (PBKDF2-SHA256, 150000 rounds). Hash browser ko kabhi nahi bhejte.
- Session token (HMAC signed, 7 din). Password reset hone par purane sessions band.
- Role ke hisaab se data filter: student ko sirf apna data milta hai.
- Student ki attendance: studentId, naam, status aur time server tay karta hai; ek din mein ek ENTRY aur ek EXIT.
- Duplicate email / enrollment ID transaction ke andar check hota hai (do phone ek saath bhi dobara register nahi kar sakte).
- Login: 5 galat try par 1 minute lock; IP par rate limit.

Ab bhi browser par bharosa (jaanbujhkar kam kiya gaya nahi hai)
- Face match (80%) aur GPS/geofence ka faisla phone ka browser leta hai, server sirf lat/lng aur photo save karta hai. Koi technical student fake data bhej sakta hai. Poora ilaaj: server par geofence check aur face verification (alag kaam).
- Password reset email + ID se hota hai (dono ko guess karna aasan ho sakta hai). Email OTP baad mein jodna behtar hai.
- Photos database mein base64 mein jaati hain. Free database (~500 MB) bharne par photos ko alag storage mein rakhna padega.

Hosting
- `ALLOWED_ORIGINS` mein sirf apni frontend site rakho. `ADMIN_PASSWORD` strong rakho, aur `VITE_DEMO_MODE=false`.

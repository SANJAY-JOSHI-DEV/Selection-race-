# Selection Race

Do logon ke liye ek private target race — Candy Crush jaisi level road par.
Targets (chapters, PYQs, mock tests) add karo, clear karte jao, aur road par dikhega kaun aage hai.

- **No backend, no sign-up.** Sab kuch aapke phone/browser ke `localStorage` mein save hota hai.
- **Live sync:** jab dono ka app khula ho, dono browsers WebRTC se seedha jud jaate hain
  (PeerJS ka free public broker sirf pehchaan karwata hai; data aap dono ke beech direct jaata hai, encrypted).
- **Manual sync:** connect na ho to Settings → *Copy my sync code* → WhatsApp par bhejo → partner paste kare.
- **Backup:** Settings → *Download backup* (JSON file). Restore bhi wahin se.

## Kaise use karein

1. Repo ke **Settings → Pages** mein jao, *Source: Deploy from a branch* chuno, branch aur `/ (root)` select karke Save karo.
   Kuch minute mein link milega: `https://<username>.github.io/<repo>/`
2. Link kholo, apna naam daalo → **Start a new race**.
3. **Copy link** se invite link partner ko bhejo. Woh kholke apna naam daale → **Join the race**.
4. **Add targets** se levels banao (ek-ek ya *Many* mein ek line = ek level). Level par tap → **Mark as cleared**.

## Privacy & security

- Repo mein koi data, key ya personal info nahi hai — sirf static code.
- Har race ka ek random secret key hota hai jo sirf invite link ke `#` ke baad rehta hai.
  `#` wala hissa kabhi kisi server (GitHub Pages bhi nahi) ko nahi jaata. Har sync message ko yeh key match karni padti hai,
  warna connection turant band.
- Broker ko sirf race ID ka SHA-256 hash dikhta hai, key nahi.
- Partner se aaya data strict validate hota hai (length limits, allowed fields) aur sirf `textContent` se dikhaya jaata hai — XSS nahi.
- Content-Security-Policy sirf apni files, Google Fonts aur PeerJS broker allow karti hai. PeerJS library repo mein hi vendored hai (`vendor/`, MIT license).
- Invite link sirf partner ke saath share karein — jiske paas link hai woh race join kar sakta hai.

Browser ka data clear karne par us device ki copy mit jaati hai — partner online aate hi live sync se wapas aa jaati hai, ya backup se restore karein.

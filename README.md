# Selection Race

2 se 4 logon ke liye ek private target race — Candy Crush jaisi level road par.
Targets (chapters, PYQs, mock tests) add karo, clear karte jao, aur road par dikhega kaun aage hai.

- **No backend, no sign-up.** Sab kuch aapke phone/browser ke `localStorage` mein save hota hai.
- **Live sync:** jab dono ka app khula ho, dono browsers WebRTC se seedha jud jaate hain
  (PeerJS ka free public broker sirf pehchaan karwata hai; data aap dono ke beech direct jaata hai, encrypted).
- **Mailbox relay (ntfy.sh):** har badlaav race ki key se end-to-end encrypt hokar ek free public relay par jaata hai. Isse sync tab bhi hota hai jab racers ek saath online na hon (relay ~12 ghante tak rakhta hai) aur jab mobile network direct connection block kare.
- **Data kabhi nahi khoyega:** har save ke saath phone par ek backup copy banti hai; race gaayab dikhe to app khud wapas laata hai. Replace hui purani race *Settings → Earlier races* (ya pehli screen par *Restore*) mein milti hai. Phone ka data poora chala jaaye to kisi racer ka invite link kholo aur *I'm <naam>* chuno — progress wapas.
- **Sync check:** Settings → *Sync check* mein race code (sab phones par same hona chahiye), connection status aur *Sync now*.
- **Manual sync:** connect na ho to Settings → *Copy my sync code* → WhatsApp par bhejo → partner paste kare.
- **Backup:** Settings → *Download backup* (JSON file). Restore bhi wahin se.
- **Offline + Install:** App bina internet ke khulta aur chalta hai (service worker). Phone par *Install app* / *Add to Home screen* se app ban jaata hai.
- **Light / Dark / Auto** theme — top bar ka chaand/suraj button ya Settings → Appearance.
- **Profile photo + naam:** road par map-pin jaisa marker, photo aur naam ke saath. Pin par tap → kis level par hai, kab pahuncha (date + time), recent clears.
- **4 racers tak:** har racer ka apna rang (emerald, berry, gold, graphite) aur rank (1st, 2nd…). Jo bhi online ho, sab aapas mein live jude rehte hain.
- **Galti se tick?** Level kholo → *Not done — move me back here*. Sabko aap wapas wahi dikhoge.
- **Race chhodna:** Settings → *Leave this race* — aapka naam, photo aur progress sabke phone se hat jaata hai.
- **Lambi road:** 400–500+ targets tak smooth — sirf screen ke aas-paas ke levels draw hote hain.

## Kaise use karein

1. Repo ke **Settings → Pages** mein jao, *Source: Deploy from a branch* chuno, branch aur `/ (root)` select karke Save karo.
   Kuch minute mein link milega: `https://<username>.github.io/<repo>/`
2. Link kholo, apna naam daalo → **Start a new race**.
3. **Copy link** se invite link doston ko bhejo (max 3 aur). Woh kholke apna naam daalein → **Join the race**.
4. **Add targets** se levels banao (ek-ek ya *Many* mein ek line = ek level). Level par tap → **Mark as cleared**.

## Privacy & security

- Repo mein koi data, key ya personal info nahi hai — sirf static code.
- Har race ka ek random secret key hota hai jo sirf invite link ke `#` ke baad rehta hai.
  `#` wala hissa kabhi kisi server (GitHub Pages bhi nahi) ko nahi jaata.
- Key kabhi network par nahi bheji jaati: dono phone HMAC challenge-response se ek-doosre ko verify karte hain.
  Jo verify na ho, uska connection 20 second mein band, aur use koi data nahi milta.
- ntfy.sh ko sirf AES-GCM encrypted data aur ek hash wala topic naam dikhta hai — naam, targets, photo kuch bhi padha nahi ja sakta.
- Broker ko sirf ek SHA-256 hash (race ID + key se bana) dikhta hai — bina link ke koi aapko dhoondh bhi nahi sakta.
- Partner se aaya data strict validate hota hai (length limits, allowed fields) aur sirf `textContent` se dikhaya jaata hai — XSS nahi.
- Content-Security-Policy sirf apni files, Google Fonts aur PeerJS broker allow karti hai. PeerJS library repo mein hi vendored hai (`vendor/`, MIT license).
- Invite link sirf partner ke saath share karein — jiske paas link hai woh race join kar sakta hai.

Browser ka data clear karne par us device ki copy mit jaati hai — partner online aate hi live sync se wapas aa jaati hai, ya backup se restore karein.

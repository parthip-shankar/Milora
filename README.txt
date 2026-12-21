MILORA MAKEOVERS WEBSITE: SETUP GUIDE
=====================================

WHAT YOU NEED
Any normal web hosting with PHP 7.4 or newer (cPanel / shared hosting is fine).
Ask the host that the "GD" PHP extension is on (it is on by default almost everywhere).

INSTALL (5 minutes)
1. Unzip this folder on your computer.
2. Upload everything inside it to the hosting's website folder (usually "public_html"):
   index.html, api.php, robots.txt, and the folders admin/, data/, uploads/
   (upload the hidden .htaccess files inside data/ and uploads/ too).
3. Open your website and scroll to the very bottom. Tap the small "Admin" link next to the
   copyright line. The first time, it asks you to create the admin password (10+ characters).
   Do this yourself right after uploading, before anyone else does.

DAILY USE (all on the website itself)
- Tap "Admin" at the bottom of the page, enter your password.
- Add photos: choose a category, pick photos (up to 30 at a time, straight from the phone
  gallery or camera), tap Upload. Photos are shrunk automatically so uploads stay fast.
- Remove photos: scroll to "Current photos" in the same panel and tap Remove.
- Change password and Log out are in the same panel. You stay logged in on that device for
  up to 2 weeks unless you tap Log out.
- The new photos appear in "Our Work" straight away.
- /admin/ is the older stand-alone admin page. It still works with the same password, but
  you do not need it.

ADD THE COMPANY PHONE / WHATSAPP NUMBER
Open index.html in a text editor, search for  const SITE=  and fill in digits with the
country code and no + or spaces, for example:
   const SITE={phone:"919876543210",whatsapp:"919876543210"};
Call and WhatsApp buttons then appear in the Contact section automatically.

FORGOT THE PASSWORD
In the hosting File Manager, delete the file  data/config.php , then open /admin/ and
create a new password straight away.

SECURITY BUILT IN
- Password is stored only as a salted hash (never readable), 5 wrong tries = 15-minute lock.
- Login protected against cross-site request attacks; session cookies are HttpOnly + SameSite.
- Uploads are checked as real images, re-encoded, renamed randomly, and PHP execution is
  blocked inside uploads/.
- Always use HTTPS (free SSL is available on most hosts).
- Nginx hosting (not Apache): the .htaccess files are ignored. Add a rule to block
  /data/ and stop PHP running inside /uploads/. Ask your host, or use Apache hosting.

BACKUP
Copy the data/ and uploads/ folders now and then. They hold the gallery and the password.

# About pulse.gov.in

This is a project I've wanted to do for a decade to replicate pulse.gov.us, which was a US government led
effort to get US Government websites to adopt HTTPS. By having a public tracker, it worked and was retired
after it met its goals.

Now with cybersecurity changing rapidly, we have a bunch of similar initiatives that need tracking, yet
again. There is Post-quantum Cryptography, the eMudhra Certificate usage, P-256 Root certs removal,
RSA-2048 getting deprecated, IPV6 support, CAA support, and a few more. So we track all of these signals
over all known Indian Government websites

## Signals

Tracking lots of different things, but the pages themselves should explain

## Extra

There are a few extra pages that aren't about cybersecurity as such, but use the information we collected
to give some nice insights. Such as:

1. Tracking [which sites are blocked outside of India](/meta/geofencing/)
2. Seeing which [Certificate Authorities are used](/meta/ca/) by Indian government websites. Spoilers: It
   is mostly LetsEncrypt
3. Finding out which Certificate Authorities [are most authorized with a CAA record](/meta/caa/)
4. Who is hosting government email by checking [most popular mailing hosts](/meta/mail/)
5. Any trivially breakable keys used for encryption by scanning using [badkeys](/meta/badkeys/)

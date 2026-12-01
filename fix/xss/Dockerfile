# Patched Juice Shop for the CYB331 XSS before/after demo.
#
# The search-bar DOM XSS lives in the compiled Angular bundle
# (frontend/dist/frontend/main.js), in SearchResultComponent.filterTable():
#
#     this.searchValue = this.sanitizer.bypassSecurityTrustHtml(t)   // t = ?q=
#
# The fix removes the trust bypass so the search term goes through Angular's
# built-in HTML sanitizer before it is bound to [innerHTML]:
#
#     this.searchValue = t
#
# main.js is a 1.2 MB minified file, so instead of committing a copy we patch
# it at build time in a throwaway stage. The build FAILS if the vulnerable line
# is not found exactly once, so a different Juice Shop version can't silently
# produce an unpatched "after" image. See main.js.diff for the source-level change.
ARG JUICE_SHOP_IMAGE=bkimminich/juice-shop:v20.5.0
FROM ${JUICE_SHOP_IMAGE} AS stock

FROM busybox:1.36 AS patch
COPY --from=stock /juice-shop/frontend/dist/frontend/main.js /main.js
RUN OLD='this.searchValue=this.sanitizer.bypassSecurityTrustHtml(t)' \
 && [ "$(grep -o "$OLD" /main.js | wc -l)" -eq 1 ] \
 && sed -i 's/this\.searchValue=this\.sanitizer\.bypassSecurityTrustHtml(t)/this.searchValue=t/' /main.js \
 && ! grep -q "$OLD" /main.js \
 && grep -q 'this.searchValue=t,' /main.js

FROM stock
COPY --from=patch /main.js /juice-shop/frontend/dist/frontend/main.js

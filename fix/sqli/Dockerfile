# Patched ("after") Juice Shop for the CYB331 SQLi before/after demo.
#
# Starts from the SAME image as the vulnerable "before" target and overwrites
# exactly one compiled file: build/routes/login.js, whose login query is changed
# from string concatenation to a parameterized query. See login.diff.
#
# The tag is pinned so login.patched.js always matches the image it replaces.
# If you bump the tag, re-copy build/routes/login.js out of the new image and
# re-apply login.diff.
ARG JUICE_SHOP_IMAGE=bkimminich/juice-shop:v20.5.0
FROM ${JUICE_SHOP_IMAGE}
COPY login.patched.js /juice-shop/build/routes/login.js

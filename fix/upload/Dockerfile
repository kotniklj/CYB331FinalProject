# Patched Juice Shop for the CYB331 file-upload before/after demo.
#
# Overwrites exactly one compiled file: build/routes/fileUpload.js, whose
# checkFileType() now rejects any upload that is not .pdf or .zip (it used to
# only record the "Upload Type" challenge and let everything through).
# See fileUpload.diff.
#
# JUICE_SHOP_IMAGE defaults to the pinned stock image. The all-classes demo
# (scripts/before_after.sh) passes the previous fix's image instead, so the
# three fixes stack into one "after" image.
ARG JUICE_SHOP_IMAGE=bkimminich/juice-shop:v20.5.0
FROM ${JUICE_SHOP_IMAGE}
COPY fileUpload.patched.js /juice-shop/build/routes/fileUpload.js

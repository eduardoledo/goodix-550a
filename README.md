# goodix-550a

Open driver for the Goodix `27c6:550a` fingerprint reader (Lenovo IdeaPad 1 15ALC7 / 82R4) on Arch-based distros.

## Decisions

- **Target:** a libfprint driver in C, intended for upstream; packaged as a PKGBUILD for Arch and up-to-date derivatives (Manjaro not specifically supported).
- **Stopgap:** proprietary TOD blob (`libfprint-2-tod1-goodix-v2` + `libfprint-tod`) until the open driver works. Migrating means removing `libfprint-tod` and re-enrolling.
- **Windows dual boot must keep working:**
  - never write the sensor PSK;
  - send APP firmware only when the sensor is in IAP mode and only the exact version Windows/the blob uses (`GFUSB_GM168SEC_APP_15045`);
  - any destructive operation requires a backup plus explicit confirmation.
- **Matching:** match-on-host with libfprint's NBIS on upscaled 80×64 images.
- **Development:** isolated libfprint build (`meson devenv`); nothing is installed into `/usr` until the driver works.
- **Done when:**
  - fprintd enroll and verify work;
  - FRR < 10% over 50 attempts with the enrolled finger;
  - 0 false accepts over 50 attempts with other fingers;
  - a recorded umockdev test exists;
  - Windows Hello still works.
- **Publishing:** kept local; the upstream MR and AUR package come only after explicit approval.

## Milestones

1. `probe/`: read-only Python + pyusb probe that reports IAP/APP mode, firmware version and whether the PSK is all zeros. It never writes.
2. If the PSK is not zero, find out how to extract it from Windows without rewriting it.
3. Write the libfprint driver.
4. Migrate from the blob to the open driver.

## system/

Configuration currently applied on this machine:

- `99-goodix-550a-no-autosuspend.rules`: disables USB autosuspend for the sensor.
- `pam-fprint-install.sh` / `pam-fprint-undo.sh`: enable or remove `pam_fprintd` (`max-tries=3 timeout=10`) for sudo, su and polkit. The login screen is left unchanged; the lock screen uses KDE's `kde-fingerprint`.

Protocol reference: [aquasr/goodix550a-linux](https://github.com/aquasr/goodix550a-linux) (LGPL-2.1).

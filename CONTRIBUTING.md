# Contributing to keqwrt

Bug reports and feature requests go to [Issues](https://github.com/Lemonochka/keqwrt/issues). Pull requests are welcome.

## Contributor License Agreement

Before a pull request can be merged, everyone who made commits in it signs the [Contributor License Agreement](CLA.md). You keep the copyright in your work. The agreement gives the project owner the right to use it, including under licenses other than AGPL-3.0, so the project can be relicensed or offered commercially without contacting every contributor.

To sign, read [CLA.md](CLA.md) and post this comment on your pull request:

```
I have read the keqwrt CLA and I agree to its terms
```

The signature is recorded once and covers all your contributions, earlier and later. Commits have to be linked to your GitHub account: the commit email must be added to the account.

## Before you open a pull request

Run the controller tests, shell checks and LuCI view syntax check:

```bash
bash tool/prepare-core.sh
( cd xray-src && go test -tags "lite,nolua,noquic,notun,noech,nobrowserdialer,noroots" ./lite/keqwrt )
node --check openwrt/files/www/luci-static/resources/view/keqwrt.js
```

Do not submit AI-generated code that you have not reviewed and tested on OpenWrt or the QEMU testbed yourself. If AI tools were used to prepare the pull request, note that in the description.

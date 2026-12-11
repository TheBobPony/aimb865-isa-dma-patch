# ANOVO AIMB-865 (865GV00C / 865GV008) ISA DMA patch

The stock AIMB-865 BIOS sends every ISA DMA channel to the LPC bus (ICH5 D31:F0 register 90h =
`FCFF`). The ISA slot sits behind a PC/PCI bridge, so DMA on ISA cards never works. The old
workaround was running `pcicmd 0 1f 0 90 <value>` after every boot
([VOGONS thread](https://www.vogons.org/viewtopic.php?t=54201)). This patch does it in the BIOS.

## What it changes

At every boot DMA 0, 1, 3, 5, 6 and 7 go to the ISA slot (reg 90h = `5475`). DMA2 (floppy), DMA4
(cascade) and the ECP parallel port's channel stay on LPC. The setup *DMA Channel* options only decide
what the BIOS can give PnP cards: *Available* = PnP cards may use it, *Reserved* = kept for a
jumpered card. It also changes:

* **Both images**
  * BIOS version 08.00.13, BIOS date 12/09/2026, copyright 1985-2027, current AMI logo.
  * System date 01/01/2027 after the RTC loses power (was 01/01/2002).
  * SMBIOS: manufacturer `ANOVO`, product `AIMB-865`, DDR memory, no ECC, AGP 8X and all slots
    listed, no "To Be Filled By O.E.M." placeholders.
  * Setup: *Intel Virtualization Tech* can be changed again; *ACPI Aware O/S* is shown (set *No*
    for DOS, Windows 9x or NT 4.0, before installing the OS); clearer help texts.
  * *Internal Graphics Mode* gets *Auto* (the new default): onboard graphics turn off when a PCI or
    AGP card is found. *Disabled* with no card now falls back to *Enabled, 8MB* instead of a dark
    screen.
  * With drives on both the CF slot and the 44-pin IDE header, the secondary channel runs at UDMA33
    (faster modes gave DMA errors). One drive alone keeps its full speed.
  * Defaults: IDE Configuration *P-ATA Only*; IRQ 5, DMA 1 and DMA 5 *Reserved* (for a Sound
    Blaster).
* **865GV00C only**
  * Intel's final CPU microcode, taken from 865GV008.
  * 865GV008's onboard video BIOS (build 3409). 00C's own (build 1236) hangs Windows Vista to 11
    at a blinking cursor and Linux live USB menus, and has a damaged text font.
  * PCI IRQ routing never uses IRQ 7 (left for ISA cards), and the onboard graphics and SATA no
    longer share an IRQ. This fixes Windows Vista+ hanging on SATA with *P-ATA Only*.
  * USB 2.0 Controller defaults to *Enabled*, mode *HiSpeed*.

## Getting the image

Download the image for your BIOS from the releases, or build it from your stock image (Python 3,
no packages needed):

```
python tools/build.py ANOVO-865GV00C.BIN ANOVO-865GV00C_ISADMA.BIN 865GV008.rom
python tools/build.py 865GV008.rom 865GV008_ISADMA.ROM
```

The 865GV00C build takes its CPU microcode and video BIOS from the stock 865GV008 image, so it
needs both. `build.py` only accepts the stock images (checked by SHA256).

| file | SHA256 |
|---|---|
| stock `ANOVO-865GV00C.BIN` | `5B23357872BB81BF6D9013725DBAFB1599A9B40FFB827F2A509C8C05EC0D9B30` |
| stock `865GV008.rom` | `3D4118F84F0150DC2CE996EB179B322C98E2788EBA5CDEEB16FB886047E24863` |
| patched 865GV00C image | `F37DCD2A29A77EEE1FE6E1865FD9CC9FF955FFE3F598FD7A8B6FEFB7B202F1C1` |
| patched 865GV008 image | `00899CE2C81F2ABF7848977D458FC1EF0B0A86A87B45EAE43158F46B2B912F2F` |

## Flashing

From a clean DOS boot (no memory managers), with AFUDOS 4.40:

```
afudos ANOVO-865GV00C_ISADMA.BIN /p /c
```

AFUDOS should report the boot block and module checksums as ok before erasing. The boot block is
not changed.

> Flash at your own risk. Keep a way to recover (AMI boot-block recovery, an external programmer
> or a spare chip). An `afudos /o` backup does not hold everything.

## Using a sound card

* **PnP card:** leave all *DMA Channel* options *Available*. `pcicmd 0 1f 0 90` shows `5475`.
* **Jumpered card:** set its DMA channel(s) and IRQ to *Reserved*.
* Keep an ECP parallel port off the card's DMA channel, or use SPP/EPP.

## Replacing only the video BIOS (865GV00C)

`tools/vbiosswap.py` puts 865GV008's video BIOS (`vbios/intel_865g_vbios_3409.bin`, unmodified)
into your own 865GV00C image and changes nothing else:

```
python tools/vbiosswap.py ANOVO-865GV00C.BIN ANOVO-865GV00C_VBIOS3409.BIN
python tools/vbiosswap.py --extract 865GV008.rom intel_865g_vbios_3409.bin   (re-create the .bin)
```

This fixes the Windows Vista+ and Linux menu hangs and the font, but not the IRQ routing. On stock
00C with *P-ATA Only*, Windows Vista+ on SATA can still hang; use the full patched image, or set
*Allocate IRQ to PCI VGA* to *No* if no ISA PnP card is installed.

## Hardware notes (tested on AIMB-865 rev 1.0s1.2)

* The ISA slot uses a Winbond W83628G PCI-ISA bridge (bus 1, behind ICH5 D30:F0) and a W83629G
  that carries ISA IRQs and DMA requests on PC/PCI pair A.
* Working: ISA IRQs, 8-bit DMA playback and record, 16-bit DMA on channel 5 (AWE64 Value), OPL FM
  on the CT4170.
* **ViBRA16X cards** (e.g. CT4170) play 16-bit sound over an 8-bit DMA channel. Through this bridge
  that plays static; 8-bit sound, FM and 16-bit recording work. No BIOS setting fixes it.
* **AWE64 Value CT4520:** 8-bit and 16-bit sound work. FM is silent in DOS and Windows XP; the
  cause wasn't found and is unlikely to be the DMA routing.
* Memory errors seen during testing came from a faulty Pentium E5800, not the BIOS.

### FSB1066/1333 CPUs run at FSB400 (not fixed)

The 865G only knows FSB400/533/800. FSB1066 and FSB1333 Core 2 CPUs report the same strap as
FSB400, so they run at a 100 MHz bus, with DDR266 at most. A BIOS can't change this. The clock
generator (Cypress CY28405) can be raised at runtime with `diag/bin/CLKSET`, but SATA fails at boot
above 100 MHz and screen errors appear above about 123 MHz. The usual hardware fix is to make the
CPU report FSB800 (BSEL pin mod); check that SATA still works at FSB800 on this board first.

## Patch addresses

| | 865GV00C | 865GV008 |
|---|---|---|
| SLAB module (1Bh) / strings (21h) | `306C0` / `2D6C0` | `2FD28` / `2CCA0` |
| hook offset in SLAB data | `1E156` | `1DDE6` |
| DMA Channel setup tokens | `148F`-`1494` | `1495`-`149A` |
| token reader | `F000:7283` | `F000:7173` |
| ECP DMA / parallel mode token | `2462` / `3400` | `2466` / `3400` |
| DMA help string id | `0159` | `0166` |
| IDE Configuration token (CMOS 8Dh) | `2468` (bits 1:0) | `246C` (bits 5:4) |
| optimal / failsafe default tables (index = CMOS byte - 10h) | `F000:089B` / `F000:0A62` | same |
| checksummed region | `1CA8`-`5FFFF` | `7C98`-`5FFFF` |

## Repository

* `tools/build.py`: builds the patched image from stock.
* `tools/vbiosswap.py` and `vbios/`: video BIOS swap for 865GV00C.
* `tools/lh5.py`: LH5 compression (AMIBIOS8 modules). `tools/ami8.py`: reads AMIBIOS8 modules.
* `tools/dmafix_asm.py`: the 16-bit DMA routine, with its source listing.
* `tools/verify.py`, `tools/modck.py`: compare images and check module checksums.
* `tools/emu_test.py`: runs the patched routine in an emulator over 1920 setting combinations.
* `tools/mklogo.py`: builds `logo/ami_logo.bin` from an SVG (needs numpy and Pillow).
* `tools/strs.py`, `tools/slab.py`: exploration helpers.
* [`diag/`](diag/README.md): DOS diagnostic tools used on the board, with sources.
* [`docs/HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md): how the patch was found and how it works.

The verification tools need `pip install -r requirements.txt`; `build.py` doesn't.

## License

Scripts and documentation: MIT (see `LICENSE`). The BIOS images belong to American Megatrends and
ANOVO; the patched images are for owners of this board.

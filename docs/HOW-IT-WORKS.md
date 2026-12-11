# How the patch was made

This walks through the reverse-engineering of the 865GV00C AMIBIOS8 image and how each piece of
the patch was built and checked. All offsets are file offsets in the 512 KB image, or offsets in
the decompressed module where noted.

> **865GV008.** The same work was repeated on the 865GV008 image. The structure is the same,
> but several addresses differ. On 008 the routine calls the token reader at `F000:7173`,
> uses ECP DMA token `2466h`, and is hooked at SLAB `1DDE6`. Its checksummed region starts at
> `7C98h`, 8 bytes before the first module. The string module there has ROMSize `3073h` in a
> dword-aligned slot of `3074h`, so the builder rounds ROMSize up to a dword when it computes
> the slot size. The README has the full side-by-side table, and `build.py` lists both images
> in its `PROFILES` table. The rest of this document uses the 00C addresses.

## 1. The problem

ICH5 LPC bridge (bus 0, device 1Fh, function 0), register 90h-91h `PCI_DMA_C`: two bits per
channel, `01b` = PC/PCI DMA, `11b` = LPC DMA, channel 4 reserved. The board's ISA slot hangs off a
PCI-ISA bridge that uses PC/PCI DMA, so any channel an ISA card uses must be `01b`. The channels
the Super I/O uses (FDC, ECP parallel port) must stay `11b`. The stock BIOS writes `FCFF` (all LPC).

## 2. Image layout

```
0x00000-0x01CA7  free (FFh)
0x01CA8-0x5FFE9  AMIBIOS8 modules (linked list, see below)
0x5FFEA          "AMIBIOSC0800" header
0x60000-0x6FFFF  NVRAM / ESCD / DMI area (never touched)
0x70000-0x7FFFF  boot block ("AMIBOOT ROM", uncompressed)
```

`AMIBIOSC0800` header: `+0Ch` word = region length / 8, `+0Eh` dword = balance value,
`+12h/+14h` = seg:off of the first module header (`DF83:000C` -> file `0x5F83C`).

**Module header (14h bytes):** `prev_lo, prev_hi (seg:off of the next module down), csize(16),
id(8), flags(8: 80h = stored, else LH5), load addr(32), ROMSize(32), ExpSize(32)`.

`tools/ami8.py` walks the chain:

| id | module | file offset | ROMSize | expanded |
|---|---|---|---|---|
| 08 | Interface (stored) | 5F83C | - | - |
| 04 | Setup client | 5B138 | 46F0 | 73C5 |
| 1B | **SLAB** (POST + runtime code) | 306C0 | 27DC4 | 4F3EB |
| 21 | **Multilanguage** (setup strings) | 2D6C0 | 2FEC | 6C5B |
| 20 | PCI option ROMs (2x) | 255C8 / 1E8B8 | | |
| 11 | CPU microcode | 02094 | | |

The modules are packed back to back with no free space between them.

### Compression

Modules use raw LHA `-lh5-` streams (13-bit dictionary, no LHA header). `tools/lh5.py`
implements:

* a decoder, checked on every stock module (option ROMs start with `55 AA`, the logo is a BMP);
* an **optimal-parse encoder** (shortest path over all hash-chain matches, Huffman costs
  re-estimated 3 times, length-limited Huffman via package-merge). It beats AMI's own encoder by
  about 1 KB on SLAB, which is the room the patch needs. Block size is capped at 2800h tokens.
  The output stays inside what AMI's streams use (code length <= 14, no single-symbol tables).
  It was cross-checked by wrapping the streams in `.lzh` files and testing with 7-Zip.

### Checksums (both are checked by AFUDOS)

1. **Per-module checksum.** Each module header is preceded by an 8-byte *pre-header*
   `[dword slot size][dword checksum]`. That pre-header sits inside the last 8 bytes of the
   previous module's ROMSize. The 32-bit dword sum from a module's pre-header up to the next
   module's pre-header must be **0**. AFUDOS reports this as "Module checksums".
2. **Image balance.** The dword sum of `[0x1CA8, 0x60000)` must be 0. The `AMIBIOSC` `+0Eh`
   dword balances it. If every module balances, this dword comes back to its stock value
   (`8F574022`), which is a good self-check.

`tools/modck.py` checks rule 1 for every module.

## 3. Where `FCFF` comes from

There's no `F890` constant or matching PCI write anywhere in SLAB. A byte search over the raw
image for `90 xx FF .. 91 xx FC` finds the ICH5 init table in the **boot block** at `0x71ED6`.
It holds 3-byte entries `reg, AND, OR` for D31:F0:

```
40 7F 00 | 41 00 08    PMBASE  = 0800h
58 3F 80 | 59 00 04    GPIOBASE = 0480h
64 00 D0               SERIRQ continuous
90 00 FF | 91 00 FC    PCI_DMA_C = FCFFh   <-- all channels LPC
E6 F7 08 | E7 00 14    LPC_EN
...
```

Nothing later in POST touches register 90h. That's why a one-off `pcicmd` write after boot
fixes it. The boot block is left alone; the patch overrides the value later in POST.

## 4. SLAB internals

The decompressed SLAB starts with `word count (20h), word data_start (2EAh)`, then `count` entries
of `dword load_addr, dword size|80000000h (bit31 = has data)`. Data for the flagged entries is
packed from `data_start`. Segment 0 is the 64 KB **F000 runtime segment** (file offset 2EAh), and
segment 2 (load 13CB0h) holds PCI/PnP POST code. `tools/slab.py` dumps the table.

Useful pieces found by disassembly (capstone):

* PCI byte/word/dword helpers take `DX = bus:devfn`, `AH = register`. There are wrappers for
  each LPC function, e.g. D31:F0 write byte = `F000:53F4`.
* The **setup token reader** at `F000:7283` takes `AX = token`, returns `AX = value`, and sets ZF
  when the value is 0. It preserves BX/CX/DX.
* Super I/O access: Winbond-style, config port `2Eh` (stored at `cs:[A0DE]`), enter
  `87h 87h`, exit `AAh`.

### Setup strings and tokens

The Multilanguage module ("GNAL"): word offsets at 18h, each relative to 18h. `tools/strs.py`
lists them:

| string id | text |
|---|---|
| 0153h-0158h | `DMA Channel 0/1/3/5/6/7` |
| 0159h | DMA help text |
| 015Ah / 015Bh | `Available` / `Reserved` |
| 010Eh | `ECP Mode DMA Channel` |

Setup controls in SLAB (around `0x2EE99`) have the form
`01 <str id> <token> 81 02 <help id> 02 <opt0> <opt1>`. That gives the DMA tokens:
ch0 `148F`, ch1 `1490`, ch3 `1491`, ch5 `1492`, ch6 `1493`, ch7 `1494`
(value 0 = Available, 1 = Reserved). The parallel port mode token is `3400h`; the BIOS treats
2 or 4 as an ECP mode. The ECP DMA token `2462h` holds the channel number.

## 5. The hook

SLAB `0x1E0EA` holds the table `{token, channel}` for the six DMA tokens. The routine just after
it (seg 2, PCI/PnP dispatcher function AH=1, "reserve legacy resources", called on every POST)
builds the reserved-DMA bitmap in DL:

```
1E139  mov si, 1D42h        ; DMA token table
1E13C  mov cx, 6
...    lodsw / call far F000:7283 / shl al, cl / or dl, al / loop
1E156  push dx              ; <-- hook (7 bytes)
1E157  xor edx, edx
1E15A  mov ebx, edx
1E15D  mov ax, 244Eh        ; next token read (AX dead before this)
```

The 7 bytes at `1E156` become `call far F000:F860 ; nop ; nop`.

## 6. The routine (F000:F860, 181 bytes)

It's placed in the zero padding between the fixed INT 15h entry (`F000:F859`) and `F000:FA60`.
That padding has no code or data references, which was checked for far pointers, immediates and
raw words. The F000 segment's 8-bit sum is kept unchanged with a compensation byte.

The routine, hand-encoded in `tools/dmafix_asm.py` (Keystone gets 16-bit `call`/`ret` wrong):

1. `mask = EBh`: every channel except 2 and 4, whether setup says *Available* or *Reserved*. A
   first version used only the *Reserved* channels (`DL & EBh`), but the BIOS PnP code never gives
   a PnP card a *Reserved* channel, so PnP cards still got LPC channels. Now the setup options
   only decide what the BIOS can give PnP cards.
2. Read setup tokens `3400h`/`2462h`. If the mode is ECP, drop the ECP channel from the mask.
3. Enter the Super I/O config mode. For LDN0 (FDC), and for LDN1 (LPT) when its `F0h` mode is
   an ECP mode: if `30h` bit 0 is set and `74h & 7 < 4`, drop that DMA channel. Exit config mode.
4. `value = FCFFh`. For each channel still in the mask, clear the field's high bit
   (`11b` -> `01b`). Write the word to `CF8h = 8000F890h` / `CFCh`.
5. Restore all registers, then do what the replaced bytes did: pop the far return address,
   `push dx` onto the caller's stack, push the return address back, set EDX = EBX = 0, `retf`.

## 7. Setup help text

String 0159h is replaced with text of the same length (padded with spaces), so the offset
table is untouched:

```
before                     after
Available: Specified       All DMA goes to ISA
DMA is available to be     slot (PC/PCI) except
used by PCI/PnP            FDC/ECP DMA (LPC).
devices.                   Available: PnP cards
Reserved: Specified        may use it. Reserved:
DMA is reserved for        for non-PnP ISA card.
use by legacy ISA
devices.
```

## 8. Rebuild (`tools/build.py`)

1. Decompress SLAB and Multilanguage, apply the routine, hook and string changes (each guarded by
   asserts on the original bytes).
2. Recompress. Write each stream into its stock slot **minus the last 8 bytes** (the next
   module's pre-header), and zero-pad. ROMSize/csize stay at stock values, because AFUDOS walks
   modules by size.
3. Rebalance the two module checksums, then the `AMIBIOSC` balance dword.

### Mistakes that are worth knowing about

* **First try** set ROMSize to the new, smaller compressed length. AFUDOS walks modules by size, landed
  in padding and **hung** right after its banner.
* **Second try** zero-padded the full slot. That overwrote the next modules' pre-headers, and the two
  rebuilt modules weren't rebalanced. AFUDOS said `Module checksums ... bad`.
* **Final** keeps the pre-headers and balances every module. AFUDOS reports `ok` and flashes.

## 9. Verification

* `tools/verify.py`: re-extracts every module. Only the routine, hook and help string differ. The
  module chain is identical, and the boot block and NVRAM area are byte-identical to stock.
* `tools/modck.py`: all 14 module checksums pass. The same check flags exactly the modules
  AFUDOS rejected in the second try.
* 7-Zip decodes both rebuilt LH5 streams byte-for-byte.
* `tools/emu_test.py`: runs the real patched hook and routine under Unicorn with mocked Super
  I/O, token reader and PCI ports. It covers 1920 combinations of reserved masks, parallel modes,
  ECP channels and Super I/O states, and checks the reg 90h value, caller stack/registers and that
  config mode is exited: `5475`, ECP on DMA3 `54F5`, ECP+EPP on DMA1 `547D`.
* On hardware: flashed with AFUDOS 4.40 (`Module checksums ... ok`) and the new help text
  shows in setup. `pcicmd 0 1f 0 90` shows `5475`.


## Hardware findings

DOS probes run on the board (not in this repo) showed:

* 8-bit PC/PCI DMA, playback and record: byte-exact.
* The CT4170 is a ViBRA16X (`CTL00F0`). Its PnP resource data offers only 8-bit DMA channels
  (0/1/3); it plays 16-bit sound over its second 8-bit channel. 16-bit record works, but in
  16-bit playback the 8237 count drops by 256 for 512 bytes consumed: each PC/PCI memory-to-I/O
  cycle reaches the card twice. W83628 reg 40h (I/O recovery, SYSCLK = PCICLK/4 or /3),
  reg 70h bits 5:4 (AD stepping) and ICH5 GEN_CNTL bit 2 (DMA collection buffer) only change it
  between "doubled" and "runaway" (the ICH5 datasheet's late-REQ# extra cycles, section 5.6.6).
  This is a bridge/card incompatibility, outside what the BIOS can set.

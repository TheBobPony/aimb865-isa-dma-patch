# DOS diagnostic tools

Small DOS `.COM` programs used to find out where ISA DMA, IRQ and FM go wrong on the AIMB-865.
They were run on the board during testing (results in the main README and
[`docs/HOW-IT-WORKS.md`](../docs/HOW-IT-WORKS.md)). Each one prints a short text report; redirect it
to a file (`DMA8X > D8X.TXT`). Run them from plain DOS (no EMM386/QEMM, no Windows). Each tool has
a `.TXT` file next to it with usage and how to read the output (`README.TXT` is the one for
PCIDUMP, because PCIDUMP itself writes `PCIDUMP.TXT`).

Sound tests assume an SB16-compatible card at 220h. Tools that change settings say so below; all
changes are temporary (a reboot restores them), and the timing sweeps put back the original values
when they finish.

| tool | changes anything? | what it does |
|---|---|---|
| `PCIDUMP` | no | dumps PCI config space of every device, ICH5 GPIO, ELCR/PIC masks and the Super I/O registers into `PCIDUMP.TXT` |
| `PCPCI` | optional (`A`, `B`, `D`, `E`) | shows ICH5 GEN_CNTL / reg 90h / GPIO and the W83628 bridge (lifting HIDE_ISA briefly to read it); can select PC/PCI pair A or B, clear the DMA collection buffer bit, or enable all W83628 IRQ/DRQ lines |
| `SBTEST` | plays 256 bytes of silence | SB16 DSP reset, mixer IRQ/DMA select, IRQ test via the 8259 IRR, and a short 8-bit DMA playback with 8237 status and remaining count |
| `DMA16` | records silence (inputs muted, restored) | records over the card's 16-bit and 8-bit DMA channels into a pattern-filled buffer; shows byte-lane, swap or address faults |
| `DMA8X` | plays/records silence | 16-bit sound over 8-bit DMA (ViBRA16X): counts the bytes each transfer really moved and shows 16-bit alignment |
| `DMA8S` | W83628 reg 40h/70h, ICH5 DCB (restored) | sweeps bridge I/O recovery, AD stepping and the DMA collection buffer, with the DMA8X byte counts per setting |
| `DMA8T` | as DMA8S, plus ISA clock PCICLK/3 | second sweep, 16-bit playback three times per setting |
| `PNPDUMP` | optional (`PNPDUMP 5` sets LDN 0 reg 75h) | ISA PnP card state: card numbers, read port, card ID, full resource data, registers of logical devices 0-3 |
| `PNPDMA` | sets PnP DMA/IRQ of CSN 1 LDN 0 | sets an ISA PnP card's DMA/IRQ directly (had no effect on the ViBRA16X, which only offers 8-bit channels) |
| `FMTEST` | optional `V` (FM volume) | detects an OPL/FM timer at 388h/220h/228h, dumps SB16 mixer 30h-47h, plays a 1 s test note |
| `CLKDUMP` | no (SMBus reads only) | ICH5 SMBus status, SPD test read, block read of the clock generator at 68h-6Fh, then a "receive byte" scan (which hangs this board's SMBus - it runs last) |
| `CLKSET` | **CPU bus clock** (until power off) | CY28405 clock chip: shows state and the TSC-measured CPU clock; `CLKSET 101`-`125` ramps the bus clock in 1 MHz steps (Dial-a-Frequency), `133` selects the 133 MHz table entry, `100` restores; `K` keeps it over a warm reboot. See the main README before using it |

## Building

`src/` has the generators. Each `mk*.py` holds the 16-bit assembly and writes the `.COM` plus a
`.lst` listing:

```
pip install keystone-engine capstone unicorn
python src/mkdma8x.py DMA8X.COM
```

`asm16.py` is a small two-pass wrapper around Keystone that encodes branches, calls and `ret`
itself (Keystone's 16-bit mode emits 32-bit forms for those) and rejects stray 66h/67h prefixes.
The generators produce the exact binaries in `bin/`.

The `emu_*.py` scripts run a `.COM` in Unicorn against fake hardware (ICH5/W83628 config space,
SB16 DSP and mixer, 8237, 8259, ISA PnP card, OPL) to check its logic and output before it goes
near real hardware, e.g. `python src/emu_dma8x.py bin/DMA8X.COM`.

`mkdma8s.py` and `mkdma8t.py` are derived from `mkdma8x.py` (same core, different test loop and
setting table).

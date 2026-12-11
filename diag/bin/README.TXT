PCIDUMP.COM - read-only hardware dump for the AIMB-865 ISA DMA problem

Boot plain DOS (no EMM386/QEMM, no Windows), with the BIOS settings you
want to examine and the ISA card in its slot.

  A:\> PCIDUMP

It writes PCIDUMP.TXT (about 15 KB) in the current directory and prints
"Wrote PCIDUMP.TXT". Send that file back.

It only reads: PCI configuration space of every device, the ICH5 GPIO
registers, the IRQ edge/level setting (ELCR) and PIC masks, and the
Super I/O configuration at port 2Eh (entering/leaving its config mode the
same way the BIOS does). It changes no settings.

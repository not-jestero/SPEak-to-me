# SPEak-to-me
This repo outlines the journey of a side-channel-attack on the Cell Broadband Engine SPE embedded rom.

## The Cell Broadband Engine

The Cell Broadband Engine (CBE) was designed by the STI alliance — Sony, Toshiba, IBM — in the mid-2000s, and is best known as the heart of the PlayStation 3 (Toshiba also shipped it into TVs and blades, IBM into the Roadrunner supercomputer). It's a heterogeneous MPSoC on one die: a single PPE (a dual-threaded 64-bit PowerPC core with AltiVec-style VMX, ~3.2 GHz in the PS3) for the general-purpose/control-plane role, plus 8 SPEs — Synergistic Processor Elements — hanging off the Element Interconnect Bus (EIB, ~200 GB/s aggregate), alongside the XDR memory controller and the FlexIO links (one of which goes to the RSX GPU).

Each SPE is deliberately independent from other processor components. It contains:

- an SPU core: a 128-bit SIMD RISC machine with 128 registers, each 128 bits wide (four 32-bit lanes) — no cache, no MMU, no floating-point exception model;
- a 256 KB Local Store (LS) — private, directly addressed memory that is the only thing the SPU can execute from or directly load/store to;
- an MFC (Memory Flow Controller) that moves data between the LS and main memory by DMA, on the SPU's behalf but asynchronously;
- a small channel interface — a bunch of signal registers for command/status communication with the PPE and other cores.

## Why the SPE design is the root of PS3 security

As you may already know, the root of it is a facility called "isolation mode". When an SPU is running in an isolated state its operation cannot be observed or modified by the other CPU cores. 
The LS is physically detached from the rest of the system and only a small portion of it (0x2000 bytes on the PS3) stays accessible to allow for intercommunication (DMA transfers and custom signals).
On the PS3, the isolation mode is used to run 2 main binaries stored on the flash memory: lv0ldr and metldr.
- lv0ldr (or first bootloader) is the very first code that runs on powerOn. It initializes IOIF bus, bootstrap XDR memory, then decrypt/verify/loads lv0 (or 2nd bootloader), starting effectively the PPE thread 0 for the first time.
- metldr (or asecure_loader) is a loader for encrypted SPU modules. It also contains the eid_root_key, perconsole material used to encrypt/decrypt individual data found on flash.
Each Cell chip has its own per-console rootkey which is embedded in the fuses, for this reason each one has its own lv0ldr and metldr encrypted differently.

## Once upon a time...

Both binaries have been hacked many years ago (2012 and before) exposing the secrets they hold, encryption keys that eventually have led to the complete and permanent compromise of the PS3 architecture.
For 14 years hackers have wondered about how isolated binaries were actually decrypted and loaded into the SPU... until now.

Recently someone discovered that each SPE has a small 0x400 bytes maskrom embedded in its circuitry, and took the effort to use a SEM to image it and extract its content, gifting it to the public.
Such ROM turned up to contain a bootstrap code for isolation load: what IBM explicitly calls "isolation load" and "isolation exit" functions in its public documents.
Sadly there were no keys there but it revealed how the encrypted binary is fetched into the LS, decrypted and verified for authenticity.

## The SPE rom code

The rom dump is public now, if you haven't checked it out please do. It consists of handwritten self-modifying assembly code tightly squeezed into only 0x400 bytes.
Try for yourself to fit a full AES algorithm in there :) Somebody defined it as "the most fascinating code I ever saw". So props to IBM/Sony engineers for that!

When a SPU isolation request is issued by the PPE the ROM is copied at 0x0 of the SPU LS and executed.
What the code does is quite simple and can be summarized like so:

At first it reads the rd_machstat SPU channel to understand if an isolation load or isolation exit was issued.
If the isolation load path is taken, the rom reads signotify 1/2 channels to get the memory address of the SPU encrypted binary to load, fetches its header, then gets the rootkey material from SPU channel 66, and uses that to generate a secondary key against the header. Such key is used to decrypt and verify the rest of the body. The decrypted SPU binary will be stored at 0x400, but before executing it a cleanup routine is called, all 128 SPU register are wiped clean as well as the LS.

The isolation exit path jumps straight to the same cleanup routine, then signals the underneath hardware logic that the SPU is ready to go back to a non-isolated state by writing 0 to undocumented channel 64.

At this point we have figured how the algorithm works and how the SPU binaries are decrypted.
That's great, but hackers want keys...

## A glitching journey

For quite some time we have wondered about the possibility of glitching the processor during the isolation load phase to see if we could somehow extract such juicy material.
Glitching the CPU clock was out of scope, too many difficulties involved, and I don't have the adequate equipment. Voltage glitching seemed a much more feasible approach.

So I started experimenting. Wired up a ChipWhisperer Lite I had laying around directly on the VCC side of capacitors under the Cell.
Many obstacles came to my mind such as: how the hell I'm gonna glitch a CPU running at 3.2Ghz? How to make the glitch land on the isolation load function without messing up all the other logic inside the CPU? Glitching a simple microcontroller is one thing, glitching a full grown 9 cores beast is another one.

<img src="images/CW-wiredup.jpeg" width=300>

Luckily, knowledge from the past came in handy. Cell processor doesn't start at 3.2Ghz at boot. Its default reference clock is 400Mhz which gets later multiplied by PLL during lv0 execution, and guess what? Since lv0ldr was dumped more than a decade ago, we can already encrypt and sign our custom lv0 code.

But the CELL has big fat capacitors all around. They would fight like hell to keep the VCC line stable, the glitch definitely will not reach the CPU internal logic.
Luckily some amazing ppl have reverse engineered the PS3 Syscon and discovered that the CPU can actually be overvolted / undervolted easily.

What If I can undervolt it to the point where it still boots but it becomes slightly unstable? That would be perfect because the glitch could be the coup de grace for an already unstable system.

I hooked up some code that replace lv0, which simply loads isolation in a loop and started experimenting with glitches of various length in different spots.
After studying the SPE rom code, I found some interesting aspects that would make good glitch candidates.

When the rom runs as "isolation load" it gets AES key material (0x10 bytes of key, 0x10 bytes of IV) from SPU ch66, then it fetches the encrypted binary header and use its metadata to generate a secondary key, this key will be used to decrypt the actual body. After the body is decrypted and verified the rom clears all spu registers and zeroes the unused part of the LS. This way when the execution pass to the isolated binary, this won't see any residue of the rom operations, destroying all hopes of recovering keys.

In the case the rom fails to verify the encrypted binary something else happens: it stops without actually cleaning registers and LS. Even if a SPU is stopped it remains in an isolated state, there's no chance of getting data out of it. Normal SPU operation is usually restored by calling the "isolation exit" function, which simply clear registers and LS and exit switching the SPU state to non-isolated again.

After a while experimenting with a spu emulator I discovered that in such case some interesting key material is left in SPU registers. In particular the last round of the AES expand key algorithm for the secondary key (generated from header remember?).

The idea was to load isolation feeding an invalid binary, let it fail. Then call isolation exit and suddenly apply the glitch. My hope was that the cleanup routine would get skipped somehow, leaving the spu in an non-isolated state but with registers and LS intact.
This ideally works because SPU doesn't reset its internal state when stopped and restarted manually. Leftover material has to be explicitly cleared, in this case by the isolation exit function.

I hooked it up. After some tries I was left with the LS filled with 0x1415161718191a1b1c1d1e1f00010203. Something was happening!

![LS_01](images/LS_01.png)

But what was that? After a while someone rightfully pointed out that this could be r9 content leftover from the rom execution.
A quick look at the ROM code revelaed that r9 is the register of choice in the LS clear loop. But r9 should have been 0. Instead it kept the value of 0x1415161718191a1b1c1d1e1f00010203 which is set near the start of the ROM code.

![LS_cleanup_routine](images/LS_cleanup_routine.png)

That would mean one thing only.

The ROM cleanup code was skipping at some point leaving most of the registers intact.
When the isolation exit function ends, the SPU is left in a non-isolated state and I could run my own non-isolated code and dump all registers out. Registers aren't cleared on SPE stop remember?

Well that worked perfectly and I was left with a full dump of the SPU registers containg leftover from just before the cleanup loop.

![regs_dump](images/regs_dump.png)

Register r7 was interesting because as said it contains the last round key for the AES key expansion of the secondary key (used to decrypt the binary body). 
AES key expansion is trivial algorithm, each round can be computed backwards leading to the original secondary key!

The strategy was to load metldr with a valid header but corrupted body, let it fail. Then call isolation exit and glitch to hopefully skip the register cleanup code.
Repeat the same for lv0ldr. That would give me both secondary AES key.
At this point I could decrypt lv0ldr and metldr on my PC. Because of how the algorithm works it was also possible to encrypt my own code and calculate a new MAC signature.

![lv0ldr_dec_aux](images/lv0ldr_dec_aux.png)

That was a great achievement. But there was a little voice inside telling myself that it wasn't over yet, I needed to get ch66 key material, for the sake of completeness.

But how to do that? The previous technique can't work since ch66 key is far gone from the SPU registers when the rom load fails and stops.
What If I could stop the isolation load function myself after some specific time, targeting the sweet spot when ch66 key is still in registers r15 and r6?
After an infinite number of tries that worked up and I was able to dump such registers!

The technique wasn't ideal though, stopping the isolation load function at the right moment requires a lot of trial and error work. Also, the glitch pulse jitter doesn't help, contributing to a very poor repeatability.

# A better approach?

Taking the same attack to a Slim PS3 running post-3.60 lv0ldr/metldr was an uphill battle from the start. Those binaries had remained uncracked because earlier vulnerabilities were patched, and pushing into uncharted territory meant dealing with constant crashes and unpredictable behavior. Even on the first test console, the glitch-based attack was notoriously finicky, with a painfully low success rate.

The breakthrough came when a friend dug into IBM's public Cell documentation and spotted an interesting detail: the SPU uses ECC error correction on both memory and instruction fetches. According to the manual, Cell registers can disable memory ECC, though instruction-fetch ECC appears locked in.

Adding that tweak to my code ahead of the attack changed everything — the success rate jumped sharply. Encouraged by the momentum, I pressed on, knowing the old approach still had plenty of rough edges. What I needed next was a cleaner, more reliable way to extract the ch66 key.

So I started again without any solid clue on what to do, this time I decided to start targeting the isolation load with my glitch.
The idea was to encrypt my own iso binary and make the ROM load it. SPU channel 66 is only readable during isolation load and the rom exits such state by writing 1 to channel 64 before passing execution to the binary. The hope was somehow to glitch during the ch64 write and hopefully skip it, then executing my own dumper code in an "isolation load" state.
This sadly never worked out but after some time something unexpected popped up.

Exploring different glitch spots in time something happened. SPU stopped with 0x281 status code, and I was left with some repeated dumps of the rom code itself in the open portion of the LS. Wow, that's something!

But why was that happening??
I started again inspecting the rom code and I found the probable cause.
Normally, the loop at 0x114 copies the binary header from 0x3ffc0 to 0x400, 0x10 bytes at a time.

![0x114_loop](images/0x114_loop.png)

Somehow the r88 register was zeroed by the glitch, leading to an infinite loop of copies of the rom from 0x0 to 0x440.
At some point, when the loop reaches 0x3ffff, it wraps around at 0x0 (memory is a donut right?) eventually overwriting itself at 0x114, leading to another infinite loop doing nothing.
Experimentation in SPU emulator led to the same conclusion.

![0x114_gdb](images/0x114_gdb.png)

Wait a second... The glitched copy loop writes at every address the data from 0x440 bytes before. This means that when 0x114 is overwritten the actual data comes from 0x3FCC0!
That's exactly in the open area of the LS!
If I can write my own instructions to that address from the PPE fast enough during the copy loop, I could get code execution on the isolation load function at the best possible moment, the rootkey hasn't been read from ch66 yet.

An overwrite of 0x8 bytes is enough to issue a rdch $3, ch27; jmp $3. This waits for the PPE to copy a ch66 dumper shellcode somewhere in the shared LS and write its address to the SPE Mailbox register.  
I hooked up some PPE code to handle the SPU Mailbox transfer and eventually I was left with such rootkey material.

![glitch_success](images/glitch_success.png)

# The tools

I'm releasing the necessary stuff to replicate the exploit yourself.  
This is designed for ChipWhisperer Lite only. With some effort it can be ported to less expensive hardware like PICOGlitcher or a custom microcontroller + crowbar circuitry. At the moment some people are working on it but it will take some time.

- ch66_exploit_lvx contains a lv0 replacement that handles the PPE side.
- ch66_exploit_glitch.py is the PC side script which handles the ChipWhisperer glitch.
- ch66_exploit_stagex is a precompiled PS3 side of the exploit designed to work with aomsin2526's (kafuu) BadWDSD setup.
- spu_encdec.c is a tool to decrypt/encrypt isolated binaries with the ch66 rootkey

## Instructions

Setting this up will require some knowledge of the PS3 and tools that are already publicly available. I'm expecting you already have those so I will be annoyingly brief.

### Requirements

- A PS3
- Syscon and Southbridge UART access
  - See the [DevWiki](https://www.psdevwiki.com/ps3) for pinouts
- ChipWhisperer Lite (or equivalent)

Verify the [minimum software version](https://consolemods.org/wiki/PS3:MinVerChk) for your PS3.

For consoles with minver < 3.60:

- NOR Flasher
  - [norway](https://github.com/hjudges/NORway) is often used in the PS3 scene

For consoles with minver >= 3.60:

- [BadWDSD](https://github.com/aomsin2526/BadWDSD) modchip installed
  - **DO NOT INSTALL QCFW**, this project uses a custom payload instead

## Rough Steps
### Solder the glitching wire
Find a VCC spot as close as possible as the CELL die, solder a coax cable and connect it to the ChipWhisperer glitch port. Keep the wire short, less than 10cm
Here are some examples:

<img src="images/solder1.png" width=150>
<img src="images/solder2.png" width=150>

### Connect the glitcher to SB UART
Tap the CW TIO04 pin to the SB uart TX line. Also connect GND to the PS3.

### Flash the LV0 replacement and verify it works
#### minver < 3.60
Compile the lv0 replacement with a PS3 toolchain, encrypt/sign it with scetool and flash it in the current flash ros region.
Boot the console and verify that it's actually executing, you'll see data on the SB uart asking to select which SPE to target.

#### minver >= 3.60
If you have a metldr.2 console, you can't sign your own lv0. In that case a different approach is used.
You need to install BadWDSD modchip and from the xmb flash the precompiled stageX provided. (do not install qcfw!). Check BadWDSD documentation on how to do that.
Once done, the modchip will boot the exploit code instead of lv0. Every other step is basically the same.

At this point you should have both uarts and ChipWhisperer connected to your PC.

### Undervolt the CELL
**Back up your Syscon EEPROM first**. Use the <a href="https://www.psdevwiki.com/ps3/Talk:SC_Communication#The_easy_peasy_lemon_squeasy_way_(UART)_(CXR/CXRF/SW)">appropriate script from here</a>.
Authenticate to PS3 Syscon and undervolt your CELL.
This can be done by issuing the 'w 50 XX' command where XX is the voltage setting. (You should check the [appropriate table](https://www.psdevwiki.com/ps3/index.php?title=Voltage_Modification) according to your syscon).
The point here is to find the minimum value at which the PS3 still boots. You'll have to find it yourself because each console is different and will tolerate different voltages. The voltage is good if lv0 boots, but lv1 does not.
You should also issue the 'w 20 FF' command which disables syscon nvm checksum. This way you don't have to patch it everytime you make a change.
To restore default CELL voltage use 'w 50 FF'.

Note: above syscon commands are specifically for a Sherwood syscon. The attack should work on every PS3 model but has been tested only on Sherwood, so if you happen to have a console with Mullion you should do your research and issue the appropriate commands instead. Voltage offset table also changes!

### Run the glitch
Once you've found your ideal glitch voltage boot the PS3 and from the SB uart select a SPE number. That will be the target for the glitch.  
Close your SB terminal emulator and launch the python script.
The "--repeat" parameter is the only meaningful one; it sets the length/strength of the crowbar pulse.
I found that values between 150 and 200 yields good results but it really depends on numerous factors such as: the SPE number, your CELL architecture and where you soldered the glitch wire.
The glitch pulse doesn't reach each SPE circuitry with the same strength, so you'll get different responses to the glitch from each of them.

The script should handle if the SB uart dies or the console crashes but that's not guaranteed everytime.
If that happens, powercycle your PS3 and try again. Also try different SPEs.
In my tests I got good repeatability, so if everything was setup properly the exploit should succeed very soon.

# Credits

A huge thank-you goes out to all the friends whose invaluable contributions made this project possible. This marks the end of the PS3 era for me — a long journey that began 15 years ago.  
Special shoutouts to Zecoxao, MikeM64, Flatz, Naerwhert, Kafuu, John Doe, Sagemono, NGX, and everyone else I was lucky enough to share this passion with.

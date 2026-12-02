The Cell Broadband Engine

The Cell Broadband Engine (CBE) was designed by the STI alliance — Sony, Toshiba, IBM — in the mid-2000s, and is best known as the heart of the PlayStation 3 (Toshiba also shipped it into TVs and blades, IBM into the Roadrunner supercomputer). It's a heterogeneous MPSoC on one die: a single PPE (a dual-threaded 64-bit PowerPC core with AltiVec-style VMX, ~3.2 GHz in the PS3) for the general-purpose/control-plane role, plus 8 SPEs — Synergistic Processor Elements — hanging off the Element Interconnect Bus (EIB, ~200 GB/s aggregate), alongside the XDR memory controller and the FlexIO links (one of which goes to the RSX GPU).

SPE anatomy. Each SPE is deliberately independent from other processor components. It contains:

- an SPU core: a 128-bit SIMD RISC machine with 128 registers, each 128 bits wide (four 32-bit lanes) — no cache, no MMU, no floating-point exception model;
- a 256 KB Local Store (LS) — private, directly addressed memory that is the only thing the SPU can execute from or load/store to;
- an MFC (Memory Flow Controller) that moves data between the LS and main memory by DMA, on the SPU's behalf but asynchronously;
- a small channel interface — mailbox and signal registers for command/status communication with the PPE and other cores.

Why the SPE design is the root of PS3 boot security.

As you may already know, the key is a facility called "isolation mode". When an SPU is running in an isolated state its operation cannot be observed or modified by the other CPU cores. The LS is physically detached from the rest of the system and only a small portion of it (0x2000 bytes on the PS3) stays accessible to allow for intercomunication (DMA transfers and custom signals).
On the PS3 isolation mode is used to run 2 main binaries stored on the flash memory: lv0ldr and metldr.
- lv0ldr (or first bootloader) is the very first code that runs on powerOn. It initializes IOIF bus, bootstrap XDR memory, then decrypt/verify/loads lv0 (or 2nd bootloader), starting effectivly the PPE thread 0 for the first time.
- metldr (or asecure_loader) is a loader for encrypted SPU modules. It also contains the eid_root_key, perconsole material used to encrypt/decrypt individual data found on flash.

Both binaries have been hacked many years ago (2012 and before) exposing the secrets they hold, encryption keys that eventually have lead to the complete and permanent compromise of the PS3 architecture.
For 14 years hackers have wondered about how isolated binares were actually decrypted and loaded into the SPU... until now.

Recently someone discovered that each SPE has a small 0x400 bytes maskrom embedded in its circuitry, and prompty used a SEM to image it and extract its content.
This turned up to be a bootstrap code for isolation load: what IBM explicitly calls "isolation load" and "isolation exit" functions.
Sadly there were no keys there but it revelead how the encrypted binary is fetched into the LS, decrypted and verified.
That's great but hackers wants keys...

For quite some time we have wondered about the possibility of glitching the processor during the isolation load phase to see if we could somehow extract sush material.

So I started experimenting. Wired up a Chip Whisperer I had laying around directly on the VCC side of capacitors under the Cell.
Many obstacles came to my mind such as: how the hell I'm gonna glitch a cpu running at 3.2Ghz? How to make the glitch lands on the isolation load fucntion without messing up all the other logic in the cpu? Glitching a simple microcontroller is one thing, glitching a full grown 9 cores CPU is another.

Luckily, knowledge from the past came in handy. Cell processor doesn't start at 3.2Ghz on boot. Its default reference clock is 400Mhz which gets multiplied by PLL only during lv0 execution, and guess what? We can already encrypt and sign our custom lv0 code.

But the CELL has big fat capacitors all around. The glitch definitely will not reach the cpu internal logic.
Luckily some ppl have reverse engineered syscon and discovered that the ps3 can actually be overvolted / undervolted.

What If I can undervolt to the point where it still boots but it becomes slightly instable? That would be perfect because the glitch could be the coup de grace in an already unstable system.

I hooked up some code that simply load isolation in a loop and started experimenting with glitches of various length and spots.

After studying the spu rom code, I found some interesting aspectes that would make good glitch candidates.

When the rom runs as "isolation load" it gets aes key material from spu ch66, then it fetches the encrypted binary header and use its metadata to generate a secondary key, this key will be used to decrypt the actual body. After the body is decrypted and verified the rom clears all spu registers and zeroes the unused part of the LS. This way when the execution pass to the isolated binary, this won't see any residue of the rom operations, destroying all hopes of recovering keys.

In the case the rom fails to verify the encrypted binary something else happens: it stops without actually cleaning registers and LS. Even if the spu is stopped it remains in an isolated state, so there's no chance of getting data out of it.
Normal SPU operation is usually restored by calling the "isolation exit" function, which simply clear registers and LS and exit switching the SPU state to non-isolated again.

After a while experimenting with a spu emulator I discovered that in such cases some interesting key material was left in SPU registers. In particular the last round of the aes expand key algorithm for the secondary key (generated from header remember?).

The idea was to load isolation feeding an invalid binary, let it fail. Then call isolation exit and suddenly apply the glitch. My hope was that the cleanup routine would get skipped somehow, leaving the spu in an non-isolated state but with registers and LS intact.
This ideally works because SPU doesn't reset its internal state when stopped. Leftover material has to be explicitly cleared, in this case by the isolation exit function.

I hooked it up. After some tries I was left with the LS filled with 0x0102031415161718191a1b1c1d1e1f. Something was happening!
But what was that? After a while something pointed out that this could be r9 content leftover from the rom execution.
A quick look at the rom code revelaed that r9 is the register of choice to do the LS clear loop. But it should have been 0. That would mean one thing only. The rom register cleanup was skipping at some point leaving most of the registers intact.

After that I thought that I could run my own program after the spu has exited the isolation state, and dump all registers out. Registers aren't cleared on spu stop remember?

Well that worked perfectly and I was left with a full dump of the spu registers.
Register r7 was interesting because as said it contains the last round key for the aes key expansion of the secondary key (body key). 
AES key expansion is trivial algorithm, each round can be computed by the next round leading to the original secondary key!

At this point I could decrypt lv0ldr and metldr. Considering how the algorithm works it was also possible to encrypt my own code! That was a great achievment.
But there was a little voice inside me telling myself that it wasn't over yet, I needed to get ch66 key material, for the sake of completeness.

But how to do that? ch66 key is far gone from the spu registers when the rom load fails and stops.
What If I could stop the isolation load myself after some specific time, targeting the sweet spot when ch66 key is still in registers r15 and r6?
After an infinite number of tries that worked up and I was able to dump such registers!

This wasn't ideal though. The glitch pulse jitter made this immensely a hard task, not very repeatable also.

What if I can find another way?

I started again without any solid clue on what to do, and this time I decided to start targeting the isolation load with my glitch.
The idea was to encrypt my own iso binary and make the rom load it. ch66 is only readable during isolation load and the rom exits that state by writing 1 to ch64 before passing execution to the binary. The hope was somehow to glitch during the ch64 write and hopefully skip this, then executing my own code in isolation load state.
This sadly never happened but after some time something unexpected popped up.

After some time exploring different glitch spots in time something happened. Spu stopped with 0x281 status code, and I was left with some repeated dumps of the rom code itself in the open portion of the LS. Wow, that's something!
But why was that happening??
I started again inspecting the rom code and I found the probably cause.
The loop at 0x114 copies the binary header from 0x3ffc0 to 0x400, 0x10 bytes at a time.( inside the isolated LS ).
Somehow the r88 register was zeroed by the glitch, leading to a infinite loop of copying the rom to the whole LS.
At some point, when the copy reaches 0x3ffff, it wraps around at 0x0 (memory is a donut right?) eventually overwriting loop code at 0x114, leading to an infinite loop.
Experimentation in SPU emulator lead to the same conclusion.

Wait a second... The copy loop writes at every address the data from 0x440 bytes before. This means that when 0x114 is overwritten the actual data comes from 0x3FCC0!
And guess what? that's exactly in the open area of the LS!!!
This means that If I can write my own instructions to that address from the PPE fast enough during the copy loop, I could get code execution on the isolation load function at the best possible moment, the spu rom hasn't read yet ch66!

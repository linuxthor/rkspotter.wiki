## cr0 write protect alteration    

In order to write to a location that should not be writable (e.g sys_call_table, some function etc) a malicious LKM may manipulate the cr0 WR bit (write protect - bit 16 of cr0) This was possible until kernel 4.16.0 by calling write_cr0 but the concept of cr0 'pinning' was introduced then (important to note it wasn't exactly to stop the case of a malicious LKM..)     

Rootkits, if they weren't already, switched to using inline assembly to modify cr0 WP as a workaround to the 'pinning'           

### Examples    

```
#if LINUX_VERSION_CODE > KERNEL_VERSION(4, 16, 0)
static inline void
write_cr0_forced(unsigned long val)
{
    unsigned long __force_order;

    /* __asm__ __volatile__( */
    asm volatile(
        "mov %0, %%cr0"
        : "+r"(val), "+m"(__force_order));
}
#endif

static inline void
unprotect_memory(void)
{
// [...]
#if LINUX_VERSION_CODE > KERNEL_VERSION(4, 16, 0)
	write_cr0_forced(cr0 & ~0x00010000);
#else
	write_cr0(cr0 & ~0x00010000);
#endif
// [...] 
}
```

### Detection  

Difficult to do well.. Probably better to focus on the integrity of certain functions/structures that might be attacked.      

One way.. 

```
// code signatures.. 
//
// 0f 22 c0            mov    %rax,%cr0
char cr0_rax[3] = {'\x0f','\x22','\xc0'};

if(memsrch(addr, len, cr0_rax, 3) != 0)
{
    return -1; 
}
```    


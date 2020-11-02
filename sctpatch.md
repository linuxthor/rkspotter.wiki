## Patching sys_call_table    

In order to 'hook' a system call a popular method is to overwrite it's entry in the sys_call_table such that execution is redirected via a function that performs some action before (optionally) calling the original function.       

Modification of the sys_call_table on modern systems requires knowledge of it's [location](kallsyms) and by being able to write to it (this may involve [cr0 WP bit modification](cr0))    

### Example    

```
```

### Detection     


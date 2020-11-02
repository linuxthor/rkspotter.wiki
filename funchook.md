## Function hooking (overwriting prologue etc)     

Rather than modify e.g sys_call_table, some other function pointer etc. a malicious LKM may directly overwrite code in a function of interest (something like a kprobe but homegrown version) - a prerequisite is to be able to perform [cr0 WP modification](cr0)  

### Example 

(See [KHOOK for an example](https://github.com/milabs/khook) )

### Detection    

TODO       

Checking integrity of certain function - looking for JMP to hook stub(?)    


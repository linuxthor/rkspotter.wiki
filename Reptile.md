##### Contents   
[Introduction](#headers)     
[Features](#features)     
[Community](#community)     
[Install process](#install)    
[Architecture](#architecture)    
[Notes](#notes)    
**--->**  [kmatryoshka](#kmatryoshka)    
**--->**  [KHOOK](#khook)    
**--->**  [kallsyms_on_each_symbol](#kallsyms_on_each_symbol)    
**--->**  [Stealth](#stealth)    
[Conclusion](#conclusion)

## Introduction

Reptile LKM Rootkit 

Reptile rootkit is an LKM based rootkit for Linux developed by f0rb1dd3n (Ighor Augusto) and distributed at [https://github.com/f0rb1dd3n/reptile](https://github.com/f0rb1dd3n/reptile) Reptile works with with a broad range of Linux kernels (2.6.* to 5.*) and is tested against a number of popular distributions to ensure compatibility.    

![Reptile project page](./images/reptile-github.png)

## Features

Reptile advertises that is has the following capability set:

![Reptile features list](./images/reptile-features.png)

Reptile ships with a configuration tool so it's possible to toggle some of those features on or off or change the way they work. This makes Reptile one of the most flexible Linux rootkits available. 

## Community

Reptile is a reasonably active open source project with multiple contributors, a wiki and an active bug tracker/ticket system:

![Reptile tickets](./images/reptile-tickets.png)

Reading the bug tracker it's apparent that Reptile is being used in a variety of situations.. 

## Install    

Here is a short YouTube video showing the configuration / install process of Reptile on Ubuntu 20.04: 

[![Reptile install](https://img.youtube.com/vi/WY70aaEhtZw/0.jpg)](https://www.youtube.com/watch?v=WY70aaEhtZw)

As it can be seen the whole process is straightforward and quick. Looking at the bug tracker there are some issues where users haven't installed all required dependencies etc but it should be expected to succeed in almost all cases if the (simple) instructions are followed.     

## Architecture

Reptile uses the [KHOOK framework](https://github.com/milabs/khook) for kernel function hooking and the [kmatryoshka loader](https://github.com/milabs/kmatryoshka) for 'stacked LKM loading' (both projects are by Ilya V. Matveychikov) 

## Notes    

Reptile is one of the most mature and feature complete public rootkits for Linux. Reptile has been tested across multiple different Linux distributions and the lead developer (f0rb1dd3n) responds promptly to bug reports where any incompatibility is mentioned:  

![Reptile ticket](./images/reptile-ticket2.png)

Like many rootkits Reptile appears to be a project written by a skilled programmer with a good understanding of Linux internals but designed to be used by those less savvy users who may view it as simply a 'black box' that makes things happen on a compromised system. With these less technical users in mind building and installing Reptile is made simple thanks to a ncurses based configuration GUI and simple instructions (essentially make/make install) The GUI allows Reptile to be configured in a number of different ways by toggling certain features on or off and by setting variables like a unique password or a custom (hidden) install path. 

### kmatryoshka 
The kmatryoshka loader is an interesting piece of code designed to take a blob of code that has been 'encrypted' with this nugget: 

```
static inline unsigned int custom_rol32(unsigned int val, int n)
{
	return ((val << n) | (val >> (32 - n)));
}

static inline void do_encode(void *ptr, unsigned int len, unsigned int key)
{
	while (len > sizeof(key)) {
		*(unsigned int *)ptr ^= custom_rol32(key ^ len, (len % 13));
		len -= sizeof(key), ptr += sizeof(key);
	}
}
```
and 'decrypt' it in order to then directly load the blob as a module. The key can be something random that is different on each build. The loader returns -EINVAL after it's work in init_module is complete so it appears as it has 'failed' and is unloaded. The second stage module of course remains loaded.     

### KHOOK
The KHOOK framework allows Reptile to avoid the typical LKM rootkit methods like overwriting entries in the syscall table and instead directly patch functions of interest in a very powerful and flexible way. 

Here is an example of find_task_by_vpid being hooked to filter out a certain task: 
```
KHOOK(find_task_by_vpid);
struct task_struct *khook_find_task_by_vpid(pid_t vnr)
{
        struct task_struct *tsk = NULL;

        tsk = KHOOK_ORIGIN(find_task_by_vpid, vnr);
        if (tsk && is_task_invisible(tsk) && !is_task_invisible(current))
                tsk = NULL;

        return tsk;
}
```
### kallsyms_on_each_symbol    
Both KHOOK and Reptile have code to make use of kallsyms_on_each_symbol to locate some Kernel symbol. This alternative to (the more common to encounter in rootkits) kallsyms_lookup_name. kallsyms_on_each_symbol takes two arguments, the first of which is a callback function to be executed once for each symbol and the second is a ptr to some data. 

```
static int ksym_lookup_cb(unsigned long data[], const char *name, void *module,
                          unsigned long addr)
{
        int i = 0;
        while (!module && (((const char *)data[0]))[i] == name[i]) {          
                if (!name[i++])
                        return !!(data[1] = addr);
        }
        return 0;
}

static inline unsigned long ksym_lookup_name(const char *name)
{
        unsigned long data[2] = {(unsigned long)name, 0};
        kallsyms_on_each_symbol((void *)ksym_lookup_cb, data);
        return data[1];
}
```
(I think that code in the callback is pretty clean. Reminds me of some stuff in a book I read (I think it was '21st Century C' by Ben Klemmens ;))

### Stealth    
Reptile contains module hiding (and unhiding code) like this:

```
static struct list_head *mod_list;

void hide(void)
{
        while (!mutex_trylock(&module_mutex))
                cpu_relax();
        mod_list = THIS_MODULE->list.prev;
        list_del(&THIS_MODULE->list);
        kfree(THIS_MODULE->sect_attrs);
        THIS_MODULE->sect_attrs = NULL;
        mutex_unlock(&module_mutex);
        
        hide_m = 1;
}

void show(void)
{
        while (!mutex_trylock(&module_mutex))
                cpu_relax();
        list_add(&THIS_MODULE->list, mod_list);
        mutex_unlock(&module_mutex);
        
        hide_m = 0;
}
``` 
This code shows a couple of things (and reminds me to take those mutexes more when I go poking around.. ;)) first the backing up of the list_head pointer THIS_MODULE->list.prev followed by the list_del operation - pretty standard - however there is then an unusual kfree of the module sect_attrs followed by setting it explicitly to NULL which is something I've seen in a couple of rootkits.   

## Conclusion

Reptile is a mature and full featured LKM rootkit with broad Linux version compatibility (something like 2.6.* all the way to 5.*) it showcases some unusual techniques (especially in using KHOOK/kmatroskya) and appears to be an ongoing development effort with a large user community.  
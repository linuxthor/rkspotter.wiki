##### Contents   
[Introduction](#headers)     
[Features](#features)     
[Community](#community)     
[Install process](#install)    
[Architecture](#architecture)    

## Introduction

Reptile LKM Rootkit

Reptile rootkit is an LKM based rootkit for Linux developed by f0rb1dd3n and distributed at [https://github.com/f0rb1dd3n/reptile](https://github.com/f0rb1dd3n/reptile)  

![Reptile project page](./images/reptile-github.png)

## Features

Reptile advertises the following capabilities:

![Reptile features list](./images/reptile-features.png)

## Community

Reptile is a reasonably active open source project with multiple contributors, a wiki and an active bug tracker/ticket system:

![Reptile tickets](./images/reptile-tickets.png)

![Reptile ticket](./images/reptile-ticket2.png)

## Install    

Here is a short YouTube video showing the configuration / install of Reptile on Ubuntu 20.04: 

[![Reptile install](https://img.youtube.com/vi/WY70aaEhtZw/0.jpg)](https://www.youtube.com/watch?v=WY70aaEhtZw)

## Architecture

Reptile uses the [KHOOK framework](https://github.com/milabs/khook) for kernel function hooking and the [kkmatryoshka loader](https://github.com/milabs/kmatryoshka) for 'stacked LKM loading' (both projects are by Ilya V. Matveychikov) 
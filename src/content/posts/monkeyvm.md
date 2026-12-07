---
title: "[Lake-CTF 2026]-Pwn/MonkeyVM[INCOMPLETE]"
published: 2026-12-03
description: " "
tags: ["stack","VM"]
category: Interpreter
---

### Overview
NOTE:This writeup is incomplete TLDR: i was busy authoring challenges for x3ctf and after that comic-con so It'd be really helpful if you extend deadline, so that I can complete this please consider this a humble request.

Around last week of Novemeber, the semester just finished, along with that me too, but then again I am an EE major, so Idek how to feel at this moment. I took a little break, and then started working on CSAW_ESC challenges, and then travelled to IITKanpur for presentation. Overall it was decent experience, my college's team grabbed 2 out of 3 podiums, and my team's(yuridaisuki) effort's got recognized and we got same prizepool as 3rd place. But it was very tiring, all of this, travelling in this cold weather.
Now after that I opened twitter for daily consumption of propoganda and ready to harass retarded-politicians and their goons, of my country (ofcourse from alt account), I saw some tweets. First guy tweeted "We are very thrilled to get thrilled in LAKE CTF". Okay, maybe they qualified and went onsite for finals. Second guy below, a chad from habibi-land tweeted, "I never had this much thrill in solving ctf challenges, I was using pen-paper whole time" Okay Okay maybe they qualified too. Then third guy below, quoted the first guy and squirted his thrill all over my tl, and commented "I like this format". Hmmm...
What is this format that chronically online person like me don't know? I can't be this busy in my studies or some goyim's competition. And Ofcourse my interest in ctf which got awakened for milliseconds, went away with me remembering that I have to author one more pwn challenge for x3ctf.

One more day passed, Then again on twitter I saw the tweet from EPFL saying there is a open writeup competition for LakeCTF 2026, and what is the prize? A PAIR OF CAT EARS!!!!!!!
And here I am writing this blog(ofcourse after cooking for x3ctf meow).
So some basic things about binary :)
```md
gef> checksec
----------------------------------------------------- Basic information -----------------------------------------------------
Canary                                  : Enabled (value: 0x85cdde00)
NX                                      : Enabled
PIE                                     : Enabled
RELRO                                   : Full RELRO
Fortify                                 : Found
--------------------------------------------------- Additional information ---------------------------------------------------
Static/Dynamic                          : Static-PIE
Symbol                                  : Found
Debuginfo                               : With debuginfo
CET SHSTK feature flag (via Ehdr)       : Not found
CET SHSTK status (via new arch_prctl IF): Unimplemented (kernel does not support; kernel supports it from 6.6)
CET SHSTK status (via procfs)           : Disabled (kernel supports but disabled)
CET SHSTK Lock status (via procfs)      : Disabled (kernel supports but no locked)
CET IBT feature flag (via Ehdr)         : Not found
CET IBT status                          : Unimplemented (at least kernel 6.6 does not support userspace IBT)
System ASLR                             : Disabled (randomize_va_space: 0)
GDB ASLR setting                        : Disabled (disable-randomization: on)
gef>

```
and
```md
chal: ELF 32-bit LSB pie executable, Intel 80386, version 1 (GNU/Linux), static-pie linked, BuildID[sha1]=dad14fa4825993cc4b31f2f07882d237a2247c73, for GNU/Linux 3.2.0, with debug_info, not stripped
```

### Source code


```c

int main(int argc, char **argv) {
  pid_t pid = -1;

  setbuf(stdin, NULL);
  setbuf(stdout, NULL);
  setbuf(stderr, NULL);

  printf("glibc %s (%s)\n", gnu_get_libc_version(), gnu_get_libc_release());

  message = mmap(NULL, sizeof *message, PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);

  if (message == MAP_FAILED) {
    perror("mmap");
    return EXIT_FAILURE;
  }

  pid = fork();

  if (pid < 0) {
    perror("fork");
    return EXIT_FAILURE;
  }

  if (pid) {
    return wait_data(pid);
  }

  printf("prog> ");

  read(STDIN_FILENO, prog, sizeof prog);

  disable_syscalls();

  process_prog();

  return EXIT_SUCCESS;
}

```
This is the main function of the source code, pretty self-explanatory ? nope.
So first of all it does some religious buffering and then some debugging with printf, and ```mmap``` a chunk with the flag ```MAP_SHARED``` and ```MAP_ANONYMOUS```.
```md

       MAP_SHARED
              Share this mapping.  Updates to the mapping are visible to
              other processes mapping the same region, and (in the case
              of file-backed mappings) are carried through to the
              underlying file.  (To precisely control when updates are
              carried through to the underlying file requires the use of
              msync(2).)

       MAP_ANONYMOUS
              The mapping is not backed by any file; its contents are
              initialized to zero.  The fd argument is ignored; however,
              some implementations require fd to be -1 if MAP_ANONYMOUS
              (or MAP_ANON) is specified, and portable applications
              should ensure this.  The offset argument should be zero.
              Support for MAP_ANONYMOUS in conjunction with MAP_SHARED
              was added in Linux 2.4.


```
Above snippet is from mmap manpage
TODO: use case here

Then  the process is forked and the child process starts with prompting user to input in prog.
```c
ins_t prog[PROG_SIZE] = {0};

typedef struct {
  opcode_t op;
  operand_t a;
  operand_t b;
} ins_t;


```
Now prog is a zeroed-global buffer of size PROG_SIZE, and of type ```ins_t```.
```c

typedef enum {
  ADD = 0,
  SUB = 1,
  MUL = 2,
  MOV = 3,
  SYS = 4,
  XOR = 5,
  LSR = 6,
} opcode_t;

typedef struct {
  operand_type_t type;
  int32_t value;
} operand_t;

typedef enum { IMM = 0, REG = 1, MEM = 2 } operand_type_t;

```
Above is definition of ```opcode_t``` and ```operand_t```. For operant_type_t, we have three option: IMM(numerical value), REG(vm register) , and MEM(vm memory region which is referenced using [] in x86_64 bit.)

After taking input from the user, the next loc calls ```disable_syscall()```,
```c

void disable_syscalls() {
  uint8_t *user_dispatch_switch = NULL;

  user_dispatch_switch =
      mmap(NULL, USER_DISPATCH_SWITCH_SIZE, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

  if (user_dispatch_switch == MAP_FAILED) {
    perror("mmap");
    exit(EXIT_FAILURE);
  }

  *user_dispatch_switch = SYSCALL_DISPATCH_FILTER_BLOCK;

  if (mprotect(user_dispatch_switch, USER_DISPATCH_SWITCH_SIZE, PROT_READ)) {
    perror("mprotect");
    exit(EXIT_FAILURE);
  }

  if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, 0, 0,
            user_dispatch_switch)) {
    perror("prctl");
    exit(EXIT_FAILURE);
  }
}
```
TODO: explain this

and next we have ```process_prog()```.

```c

void process_prog() {
  state_t *state = NULL;
  sys_args_t sys_args;

  memcpy(sys_call_table, sys_call_defaults, sizeof sys_call_table);

  state = calloc(1, sizeof *state);

  if (!state) {
    DIE("calloc failed");
  }

  sys_args.sys_nb = BRK;
  sys_args.args[0].type = IMM;
  sys_args.args[0].value = DATA_MIN_SIZE;
  if (handle_brk(state, &sys_args) != DATA_MIN_SIZE) {
    DIE("init data fail!");
  }

  for (size_t pc = 0; pc < 0x100; ++pc) {
    process_ins(state, prog, pc);
  }
}

```
Now the process prog does something, like process the prog.
First of all definition of ```state_t``` and ```sys_args_t```.
```c

typedef struct {
  char *data;
  int32_t regs[N_REGS];
  size_t data_size;
} state_t;


typedef struct {
  uint32_t sys_nb;
  operand_t args[N_SYS_ARGS];
  int32_t out;
} sys_args_t;

```
So in ```state``` is of datatype ```state_t```, which has ```data``` pointer, regs array of size N_REGS and data_size.
and we can see the sys_args similarly have args array of type operand_t and of size N_SYS_ARGS, a sys_nb(syscall number) and one out(maybe to store the output).
After that some data copy to sys_Cal_Table(TODO)
After that, it allocates memory for ```state``` on heap and initializes the sys_args with syscall ```BRK``` and of type ```IMM``` and calls ```handle_brk(state, &sys_args)```.
Now the value of ```N_SYS_ARGS``` is 0x2 but currently only 0x0 is initialized.
```c

int handle_brk(state_t *state, sys_args_t *sys_args) {
  int32_t amount = sys_args->args[0].value;
  size_t data_size = state->data_size + amount;
  size_t tmp_data_size = data_size;
  char *data = NULL;

  if (data_size > DATA_MAX_SIZE) {
    amount -= (data_size - DATA_MAX_SIZE);
    data_size = DATA_MAX_SIZE;
  }

  if (data_size < DATA_MIN_SIZE) {
    state->data = NULL;
    state->data_size = 0;
    return 0;
  }

  if (data_size <= state->data_size) {
    state->data_size = data_size;
    return amount; // weird behaviour cuz why its returning negative value
  }

  data = malloc(data_size);
  memset (data, 0, data_size); // allocate buffer and null them but 8 bytes
                               // uninitialized data hopebait

  if (!data) {
    DIE("malloc failed");
    return 0;
  }

  if (state->data) {
    memcpy(data, state->data, state->data_size);
    free(state->data);
  }

  state->data = data;
  state->data_size = data_size;
  return amount;
}
```
Okay so it does something and allocate a ```data_size``` chunk, after checking the boundaries. I still don't know why ```tmp_data_size``` is used here. Now if there is already a ```state->data``` it frees that pointer. In this case, ```state->data``` is null. so after this it updates the allocated_chunk pointer to ```state->data``` and also ```data_size```.
If the state->data is not null, then it copies the value at state->data into new allocated_chunk and frees the state->data.


After this, process_ins is called with pc from 0x0 to 0x100.
```c
  state_t *state = NULL;
  //pc from 0x0 to 0x100
  //prog is input
  //state is initally nulled but after the handle_brk

  //state->data = data;
//  state->data_size = data_size;


    process_ins(state, prog, pc);

```
```c

void process_ins(state_t *state, ins_t *prog, int32_t pc) {
  int32_t *a = NULL;
  char *brk = NULL;
  int16_t brk_amount = 0;
  ins_t *ins = NULL;

  ins = &prog[pc];

  a = get_operand_addr (state, &ins->a); // can be the vuln/ a can't be IMM

  if (!a) {
    DIE("null deref");
  }

  switch (ins->op) {
  case ADD:
    *a += get_operand_value(state, &ins->b);
    break;
  case SUB:
    *a -= get_operand_value(state, &ins->b);
    break;
  case MUL:
    *a *= get_operand_value(state, &ins->b);
    break;
  case MOV:
    *a = get_operand_value (state, &ins->b); // is there  bound check ? idtso
    break;
  case XOR:
    *a ^= get_operand_value(state, &ins->b);
    break;
  case LSR:
    *a >>= ABORT = 1, BRK = 45(state, &ins->b);
    break;
  case SYS:
    handle_sys(state, &ins->a, &ins->b);
    break;
  default:
    DIE("invalid opcode");
    break;
  }
}

```
Now this is all the instruction case and what is happening in it. It's self explanatory i think. a pointer contains operand address and b(assuming) contains operand_value.
I am going to try something which is new to me: ASCII ART to explain this.
TODO:remove the debug
The ```ins``` variable stores the address of prog[pc], okay sorry i am doing shit now, i'll clean it.
size of ins_t ->0x14
size of opcode_t ->0x18
size of operand_t ->0x8

|                                      |
|opcode_t op| operand_t a | operand_t b|
|                                      |
So above is prog memory structure for any pc.
Honestly at this point, I felt like no ```get_operand_value``` and ```get_operand_addr``` is not self explanatory. cuz IMM-IMM case is simple, but what about REG and MEM case. and what if there is no bound check in any of these cases ?
```c

int32_t get_operand_value(state_t *state, operand_t *operand) {
  int32_t *addr = NULL;

  if (operand->type == IMM) {
    return operand->value;
  }

  addr = get_operand_addr(state, operand);

  if (!addr) {
    DIE("operand null deref");
  }

  return *addr;
}


```
This is the ```get_operand_value```.
```c

int32_t *get_operand_addr(state_t *state, operand_t *operand) {

  size_t idx = (size_t)operand->value;

  if (operand->type != MEM && operand->type != REG && operand->type != IMM) {
    DIE("invalid operand type");
  }

  if (operand->type == MEM && state->data_size > DATA_MAX_SIZE) {
    DIE("memory corruption");
  }

  if (operand->type == REG && idx < N_REGS) {
    return &state->regs[idx];
  }

  if (operand->type == MEM && state->data &&
      state->data_size >= sizeof(int32_t) &&
      idx <= state->data_size - sizeof(int32_t)) {
    return (int32_t *)&state->data[idx];
  }

  return NULL;
}
```
this is ```get_operand_addr```.
```get_operand_value``` has just one extra case for IMM, I mean it's pretty logical that a can't be IMM, otherwise MOV will fault, and with one leak we control everything.
Now it's clear, if the operand type is REG, then state->regs[idx] and if it's MEM then data pointer(one allocated initally by handle_brk).
Okay now it's time for ```handle_sys``` analysis.
```c
void handle_sys(state_t *state, operand_t *a, operand_t *b) {
  sys_args_t sys_args = {0};
  void *a_addr = NULL;
  sys_call_f f;

  a_addr = get_operand_addr (state, a); // no null byte deref check

  memcpy(&sys_args, a_addr, sizeof sys_args);

  if (!valid_sys_nb(sys_args.sys_nb)) {
    DIE("unexpected syscall number");
  }

  f = sys_call_table[sys_args.sys_nb];

  if (!cfi(state, f)) {
    DIE("unexpected syscall handler");
  }

  sys_args.out = f (state, &sys_args);         // no check here
  memcpy (a_addr, &sys_args, sizeof sys_args); // what if the size of sys_args
                                               // is less than size of a_addr.
}
```
After seeing this code, I sighed and looked at the fan above in my room, as the TODO:day-night had arrived, where  I no longer needed to rely on chatbots for hunting the bugs, or was it just an affirmative-cope of my shitty code writing skills, only me at that moment knew.
Looking at the both ```memcpy```, it's pretty clear that there is an OOB. and the only problem left is how to trigger and exploit it?.
After this breakthrought whoo lsgo; I lost concentration and slept.

Looking at the code, To trigger handle_brk, we have to mov proper sys_args to a_addr, so that first memcpy do its work and then after some checks we get another memcpy. and looking again at the source code, I think there's a hidden bomb in this loc.
```c

  if (state->data) {
    memcpy(data, state->data, state->data_size);
    free(state->data);
  }

```
If state->data is not null, then it will be freed.

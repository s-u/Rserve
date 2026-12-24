# Tests of resuming sessions in object-capability mode

`resume.R` tests `oc.resume`: sessions that outlive their connection. Each
test starts a server of its own (the stand-alone Rserve binary of the
**installed** package, so install the version you want to test first) and
talks QAP to it. The tests are not run by `R CMD check`.

```sh
Rscript test/ocap/resume.R [path/to/Rserve [pattern]]
```

They need unix and python3 (`relay.py`: R cannot connect to local sockets).

| Test | Checks |
|---|---|
| off by default | `CMD_OCinit` is unchanged and the session ends with its connection |
| resume after a drop | same process, workspace and capabilities; access to the socket; the token is not logged |
| wrong token | is refused and does not disturb the session |
| output while there is no client | it arrives after resuming, once and in order, with the result of the call |
| resume while R is computing | a client takes over a session whose old connection still looks alive |
| a client that does not read | another one can take over although R is blocked sending |
| more output than is kept | `oc.resume.buffer`, and the message standing for those dropped |
| input | a question is asked again until it is answered |
| linger | `oc.resume.linger`, not counting the time R is busy; a client can change it |
| a client that never calls | does not leave a session behind |
| forked processes | output of `parallel` children is marked and survives the client |
| compute process | the same with `Rserve_fork_compute` |

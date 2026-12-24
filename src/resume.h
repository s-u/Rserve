#ifndef RESUME_H__
#define RESUME_H__

/* Sessions in object-capability mode that outlive their connection, see
   resume.c. Nothing here has any effect unless "oc.resume enable" is set. */

#include <sisocks.h>
#include <stddef.h>

struct phdr;

/* handle a configuration setting (oc.resume, oc.resume.*).
   returns 1 if it was known, 0 otherwise */
int  resume_config(const char *key, const char *value);

/* make the session served on the connection *s resumable (if enabled).
   s has to stay valid until resume_end(); *s is replaced when a client
   resumes the session and is -1 while there is none.
   returns 1 on success, 0 if the session cannot be resumed */
int  resume_start(SOCKET *s);
/* no more resuming: close and remove the socket, forget what was sent */
void resume_end(void);
/* same, but in a forked process that is not the session: the session's
   socket is left alone */
void resume_forget(void);

/* 1 if s is the connection of a resumable session of this process */
int  resume_active(const SOCKET *s);
/* 1 if this process was forked by a resumable session (e.g. by the parallel
   package) and s is a copy of the connection of that session */
int  resume_forked(const SOCKET *s);

/* send the initial message: like CMD_OCinit with the given payload, but
   with the parameters needed to resume added to it. <0 on error */
int  resume_send_init(const void *payload, size_t len);
/* send a message, or keep it until there is a client. Returns 0 on success,
   which includes the latter */
int  resume_send(const struct phdr *ph, const void *body, size_t len);
/* a message from the client has been read completely */
void resume_received(int cmd);
/* the connection has failed: close it. Returns 1 if the session continues
   without a client, 0 if it is over */
int  resume_lost(void);

/* add the sockets that clients resume the session on, returns the new max */
int  resume_fdset(fd_set *fds, int max_fd);
/* let a client resume the session if there is one asking for it. Does not
   block. Returns 1 if the connection has been replaced */
int  resume_poll(void);
/* to be called regularly while R is idle, busy is set if R is computing
   nonetheless (compute process). Returns 1 if the session has been without
   a client for too long */
int  resume_expired(int busy);

#endif

/*--- The following makes the indenting behavior of emacs compatible
      with Xcode's 4/4 setting ---*/
/* Local Variables: */
/* indent-tabs-mode: t */
/* tab-width: 4 */
/* c-basic-offset: 4 */
/* End: */

#ifndef GOTUNNEL_TRAY_DARWIN_H
#define GOTUNNEL_TRAY_DARWIN_H

#include <stddef.h>

void gtTrayInit(const void *iconBytes, size_t iconLen);
void gtTrayUpdate(int stateCode, const char *statusText, int canDisconnect);
void gtTrayActivateApp(void);
void gtTrayClose(void);

#endif

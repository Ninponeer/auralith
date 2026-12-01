#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void win() {
    printf("FLAG{5m45h_th3_574ck_g3t_th3_fl4g}\\n");
    fflush(stdout);
}

void vulnerable_function() {
    char buffer[64];
    gets(buffer);
    printf("You entered: %s\\n", buffer);
}

int main() {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
    
    printf("Welcome to the buffer overflow challenge!\\n");
    printf("Buffer size: 64 bytes. Read size: 256 bytes.\\n");
    printf("Try to call the win function at 0x401156\\n");
    printf("Input: ");
    fflush(stdout);
    
    vulnerable_function();
    
    return 0;
}
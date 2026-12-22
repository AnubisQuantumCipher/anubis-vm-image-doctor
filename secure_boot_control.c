#include <efi.h>
#include <efilib.h>
static unsigned char port_read(unsigned short port) {
    unsigned char v; __asm__ volatile("inb %1,%0":"=a"(v):"Nd"(port)); return v;
}
static void port_write(unsigned short port,unsigned char v) {
    __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port));
}
EFI_STATUS efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *system) {
    static const char marker[]="IMAGE-DOCTOR-UNSIGNED-CONTROL-EXECUTED\r\n";
    InitializeLib(image,system);
    for (unsigned i=0;i<sizeof(marker)-1;i++) {
        unsigned j;
        for (j=0;j<100000;j++) if (port_read(0x3fd)&0x20) break;
        if (j==100000) return EFI_DEVICE_ERROR;
        port_write(0x3f8,(unsigned char)marker[i]);
    }
    uefi_call_wrapper(RT->ResetSystem,4,EfiResetShutdown,EFI_SUCCESS,0,NULL);
    return EFI_SUCCESS;
}

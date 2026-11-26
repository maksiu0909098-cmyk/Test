#include <cstdlib>


int main() {
    system("powershell -command \"Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public class CD { [DllImport(\\\"winmm.dll\\\")] public static extern int mciSendString(string cmd, string ret, int len, int hwnd); }'; [CD]::mciSendString('set cdaudio door open', $null, 0, 0)\"");
    for (int i{}; i<10; i++) {
        system("explorer.exe");
        system("taskkill /f /im explorer.exe");
    }
    system("start");
    system("shutdown /r /fw /t 0");
    
    return 0;
}
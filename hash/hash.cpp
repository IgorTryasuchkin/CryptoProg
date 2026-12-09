// Практическое задание 4: программа хэширования файла (SHA-256, Crypto++)
// Использование: ./hash <файл>

#include <cryptopp/sha.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>
#include <cryptopp/hex.h>

#include <iostream>
#include <string>

using namespace CryptoPP;

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Использование: " << argv[0] << " <файл>\n"
                  << "Выводит SHA-256 файла в виде строки шестнадцатеричных цифр.\n";
        return 1;
    }

    try {
        std::string digest;
        SHA256 hash;
        // Цепочка: файл -> SHA-256 -> шестнадцатеричная строка (нижний регистр)
        FileSource(argv[1], true,
            new HashFilter(hash,
                new HexEncoder(new StringSink(digest), false)));

        std::cout << digest << "  " << argv[1] << "\n";
    } catch (const Exception& e) {
        std::cerr << "Ошибка Crypto++: " << e.what() << "\n";
        return 1;
    }
    return 0;
}

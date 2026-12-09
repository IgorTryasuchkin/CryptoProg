// Практическое задание 4: шифрование/расшифрование файла
// Алгоритм: AES-256, режим CBC, дополнение PKCS#7.
// Ключ вырабатывается из пароля через PBKDF2-HMAC-SHA256 со случайной солью.
// Формат файла: [соль 16 байт][IV 16 байт][шифртекст]

#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>

#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace CryptoPP;

static const unsigned int ITERATIONS = 100000;
static const size_t SALT_LEN = 16;
static const size_t IV_LEN = AES::BLOCKSIZE;   // 16 байт

void usage(const char* prog) {
    std::cerr
        << "Использование:\n"
        << "  " << prog << " -e|-d -i <вход> -o <выход> -p <пароль>\n"
        << "  -e  зашифровать файл\n"
        << "  -d  расшифровать файл\n"
        << "  -i  файл с исходными данными\n"
        << "  -o  файл для записи результата\n"
        << "  -p  пароль для формирования ключа\n";
}

void deriveKey(const std::string& password, const byte* salt,
               byte* key, size_t keyLen) {
    PKCS5_PBKDF2_HMAC<SHA256> kdf;
    kdf.DeriveKey(key, keyLen, 0,
                  reinterpret_cast<const byte*>(password.data()), password.size(),
                  salt, SALT_LEN, ITERATIONS);
}

int main(int argc, char* argv[]) {
    char mode = 0;
    std::string inPath, outPath, password;

    try {
        for (int i = 1; i < argc; ++i) {
            std::string arg = argv[i];
            auto nextValue = [&]() -> std::string {
                if (i + 1 >= argc) throw std::runtime_error("не задано значение для " + arg);
                return argv[++i];
            };
            if (arg == "-e")      mode = 'e';
            else if (arg == "-d") mode = 'd';
            else if (arg == "-i") inPath = nextValue();
            else if (arg == "-o") outPath = nextValue();
            else if (arg == "-p") password = nextValue();
            else throw std::runtime_error("неизвестный параметр " + arg);
        }
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << "\n";
        usage(argv[0]);
        return 1;
    }

    if (!mode || inPath.empty() || outPath.empty() || password.empty()) {
        usage(argv[0]);
        return 1;
    }
    if (inPath == outPath) {
        std::cerr << "Ошибка: входной и выходной файлы должны различаться\n";
        return 1;
    }

    try {
        byte key[AES::MAX_KEYLENGTH];   // 32 байта, AES-256

        if (mode == 'e') {
            byte salt[SALT_LEN], iv[IV_LEN];
            AutoSeededRandomPool rng;
            rng.GenerateBlock(salt, SALT_LEN);
            rng.GenerateBlock(iv, IV_LEN);
            deriveKey(password, salt, key, sizeof key);

            std::ofstream fout(outPath, std::ios::binary);
            if (!fout) throw std::runtime_error("не удалось создать " + outPath);
            fout.write(reinterpret_cast<const char*>(salt), SALT_LEN);
            fout.write(reinterpret_cast<const char*>(iv), IV_LEN);

            CBC_Mode<AES>::Encryption enc(key, sizeof key, iv);
            FileSource(inPath.c_str(), true,
                new StreamTransformationFilter(enc, new FileSink(fout)));

            std::cout << "Зашифровано: " << inPath << " -> " << outPath << "\n";
        } else {
            std::ifstream fin(inPath, std::ios::binary);
            if (!fin) throw std::runtime_error("не удалось открыть " + inPath);

            byte salt[SALT_LEN], iv[IV_LEN];
            fin.read(reinterpret_cast<char*>(salt), SALT_LEN);
            fin.read(reinterpret_cast<char*>(iv), IV_LEN);
            if (!fin) throw std::runtime_error("файл слишком короткий или повреждён");
            deriveKey(password, salt, key, sizeof key);

            std::ofstream fout(outPath, std::ios::binary);
            if (!fout) throw std::runtime_error("не удалось создать " + outPath);

            CBC_Mode<AES>::Decryption dec(key, sizeof key, iv);
            FileSource(fin, true,
                new StreamTransformationFilter(dec, new FileSink(fout)));

            std::cout << "Расшифровано: " << inPath << " -> " << outPath << "\n";
        }
    } catch (const Exception& e) {
        std::cerr << "Ошибка Crypto++: " << e.what() << "\n";
        if (mode == 'd')
            std::cerr << "Возможно, указан неверный пароль или файл повреждён\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << "\n";
        return 1;
    }
    return 0;
}

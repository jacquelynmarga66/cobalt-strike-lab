#!/usr/bin/env python3
"""
Cobalt Strike Activation Emulator — Lab-Grade Tool
===================================================
Назначение: эмуляция механизма активации Cobalt Strike 4.9
в изолированной лабораторной среде для изучения:

  - структуры JAR-подписей (RSA/SHA-256, PKCS#7, jarsigner)
  - байт-кода JVM и методов проверки лицензии
  - методов обнаружения модифицированных артефактов

НЕ предназначен для обхода лицензионной защиты в production-среде.
Используйте только на собственных легально приобретённых копиях
в рамках sanctioned red team engagements.

Usage:
    python3 emulator.py --jar /path/to/cobaltstrike.jar [--run] [--output-dir /tmp/out]
"""

from __future__ import annotations

import argparse
import logging
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("cs-emulator")


# ===================================================================
# 1. JAR Unpacker / Repacker
# ===================================================================

class JarTool:
    """Работа с JAR как с ZIP-архивом."""

    @staticmethod
    def unpack(jar_path: Path, dest_dir: Path) -> None:
        """
        ------------------------------------------------------------------
        Распаковка JAR.

        Реальный механизм защиты #1 — JAR Signing (jarsigner):
        Cobalt Strike подписывается закрытым ключом разработчика.
        JAR содержит:
          - META-INF/MANIFEST.MF   — хеши (SHA-256) каждого файла
          - META-INF/*.SF          — хеш манифеста + хеши отдельных записей
          - META-INF/*.RSA / *.DSA — цифровая подпись (PKCS#7) поверх .SF

        Любое изменение .class-файла ломает цепочку:
          class → MANIFEST.MF → .SF → .RSA

        JVM при наличии SecurityManager может проверять подпись при загрузке.
        Однако TeamServer запускается без SecurityManager, поэтому проверка
        происходит только на уровне приложения (см. ниже).
        ------------------------------------------------------------------
        """
        dest_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(jar_path, "r") as zf:
            zf.extractall(dest_dir)
        log.info("JAR распакован в %s", dest_dir)

    @staticmethod
    def repack(source_dir: Path, output_jar: Path) -> None:
        """
        Упаковка модифицированных файлов обратно в JAR.

        Важно: при упаковке порядок записей и флаги сжатия могут отличаться
        от оригинала. Это создаёт артефакты, обнаруживаемые при forensics
        (см. раздел «Обнаружение» в конце файла).
        """
        output_jar.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output_jar, "w", zipfile.ZIP_DEFLATED) as zf:
            for file_path in sorted(source_dir.rglob("*")):
                if file_path.is_file():
                    arcname = str(file_path.relative_to(source_dir))
                    zf.write(file_path, arcname)
        log.info("Модифицированный JAR сохранён: %s", output_jar)


# ===================================================================
# 2. MANIFEST.MF Patcher
# ===================================================================

class ManifestPatcher:
    """
    Удаление записей подписи из MANIFEST.MF.

    Реальный механизм защиты #2 — Manifest Verification:
    MANIFEST.MF содержит секцию для каждого файла JAR:
        Name: authorization/Auth.class
        SHA-256-Digest: <base64 хеш>

    При изменении Auth.class его хеш в манифесте становится невалидным.
    Приложение может сверить хеш при загрузке класса через:
        java.util.jar.JarFile + JarEntry.getCertificates()

    Удаление записей ломает проверку, но и оставляет артефакт:
    отсутствие подписи у конкретных классов при наличии подписи у других.
    """

    # Атрибуты, относящиеся к подписи, которые нужно удалить
    SIGNATURE_KEYS: set[str] = {
        "SHA-256-Digest",
        "SHA1-Digest",
        "SHA-256-Digest-Manifest",
        "SHA1-Digest-Manifest",
        "SHA-256-Digest-Manifest-Main-Attributes",
        "SHA1-Digest-Manifest-Main-Attributes",
        "Digest-Algorithms",
        "Magic",
    }

    @classmethod
    def patch(cls, manifest_path: Path) -> None:
        """
        ------------------------------------------------------------------
        Обработка MANIFEST.MF:
        1. Удаление digest-атрибутов из главной секции
        2. Удаление per-entry секций (Name: ...) целиком —
           они содержат хеши конкретных файлов

        Оставляем только Main-Class и другие нефункциональные атрибуты.
        ------------------------------------------------------------------
        """
        original = manifest_path.read_text(encoding="utf-8")
        lines = original.splitlines()
        cleaned: list[str] = []
        in_signature_block = False

        for line in lines:
            # Начало per-entry секции — содержит хеш файла
            if line.startswith("Name: "):
                in_signature_block = True
                continue

            if in_signature_block:
                # Пустая строка завершает per-entry блок
                if line.strip() == "":
                    in_signature_block = False
                continue

            # Удаляем digest-атрибуты из main секции
            if cls._is_signature_attribute(line):
                continue

            cleaned.append(line)

        manifest_path.write_text("\n".join(cleaned) + "\n", encoding="utf-8")
        log.info("MANIFEST.MF очищен от записей подписи")

    @classmethod
    def _is_signature_attribute(cls, line: str) -> bool:
        """Checks if line is a digest attribute (Key: Value format)."""
        for key in cls.SIGNATURE_KEYS:
            if line.startswith(key + ":"):
                return True
        return False


# ===================================================================
# 3. Bytecode Patcher — JVM Class File Manipulation
# ===================================================================

@dataclass
class MethodInfo:
    """Метаданные метода в class-файле."""
    access_flags: int
    name: str
    descriptor: str
    code_offset: int = 0
    code_length: int = 0
    bytecode: bytes = b""


class ClassFileParser:
    """
    Парсер JVM class-файла (формат спецификации Java SE 21, §4).

    Реальный механизм защиты #3 — Integrity Check в байт-коде:
    Auth.class содержит метод(ы) проверки лицензии, которые:
      - Вычисляют хеш лицензионного ключа
      - Сверяют с вшитым публичным ключом RSA
      - Проверяют срок действия и watermarks
      - Сравнивают hardware-id (MAC-адрес, серийный номер диска)

    Типичные сигнатуры:
      - public boolean isLicensed()           → ()Z
      - public static boolean check()         → ()Z
      - public boolean validate(String key)   → (Ljava/lang/String;)Z

    Также применяется обфускация:
      - String encryption (Allatori / Zelix KlassMaster)
      - Control-flow flattening
      - InvokeDynamic для запутывания call-графа
      - Переименование методов в нечитаемые имена

    Инжект «всегда true» заменяет тело метода на:
      iconst_1  (0x04) — загрузить 1 (true) на стек
      ireturn   (0xAC) — вернуть значение со стека
    """

    MAGIC = 0xCAFEBABE

    # Константы пула, которые нам нужны (Java SE 21, §4.4)
    CONSTANT_UTF8 = 1

    # Методы, возвращающие boolean
    # ()Z, (Ljava/lang/String;)Z, (I)Z, и т.д.
    BOOLEAN_RETURN_PATTERNS: tuple[str, ...] = (")Z",)

    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0
        self.constant_pool: list[dict] = []
        self.methods: list[MethodInfo] = []

    # ---- Чтение примитивов ----

    def _u1(self) -> int:
        val = self.data[self.offset]
        self.offset += 1
        return val

    def _u2(self) -> int:
        val = struct.unpack_from(">H", self.data, self.offset)[0]
        self.offset += 2
        return val

    def _u4(self) -> int:
        val = struct.unpack_from(">I", self.data, self.offset)[0]
        self.offset += 4
        return val

    def _read_bytes(self, n: int) -> bytes:
        val = self.data[self.offset : self.offset + n]
        self.offset += n
        return val

    # ---- Парсинг constant pool ----

    def _parse_constant_pool(self) -> None:
        cp_count = self._u2()
        # Индексы 1..cp_count-1
        self.constant_pool = [{}]  # фиктивный нулевой элемент
        i = 1
        while i < cp_count:
            tag = self._u1()
            entry: dict = {"tag": tag}
            if tag == self.CONSTANT_UTF8:
                length = self._u2()
                entry["bytes"] = self.data[self.offset : self.offset + length].decode("utf-8", errors="replace")
                self.offset += length
            elif tag in (3, 4):  # Integer, Float
                self._u4()
            elif tag in (5, 6):  # Long, Double (занимают 2 слота)
                self._u4(); self._u4()
                i += 1  # long/double занимает два индекса
            elif tag == 7:  # Class
                entry["name_index"] = self._u2()
            elif tag == 8:  # String
                entry["string_index"] = self._u2()
            elif tag in (9, 10, 11):  # Fieldref, Methodref, InterfaceMethodref
                entry["class_index"] = self._u2()
                entry["name_and_type_index"] = self._u2()
            elif tag == 12:  # NameAndType
                entry["name_index"] = self._u2()
                entry["descriptor_index"] = self._u2()
            elif tag == 15:  # MethodHandle
                self._u1(); self._u2()
            elif tag == 16:  # MethodType
                self._u2()
            elif tag == 17:  # Dynamic
                self._u2(); self._u2()
            elif tag == 18:  # InvokeDynamic
                self._u2(); self._u2()
            elif tag == 19:  # Module
                self._u2()
            elif tag == 20:  # Package
                self._u2()
            else:
                raise ValueError(f"Неизвестный тег constant pool: {tag} на позиции {self.offset - 1}")
            self.constant_pool.append(entry)
            i += 1

    def _get_utf8(self, index: int) -> str:
        entry = self.constant_pool[index]
        if entry.get("tag") != self.CONSTANT_UTF8:
            return f"<not-utf8-{index}>"
        return entry.get("bytes", "")

    # ---- Парсинг methods ----

    def parse(self) -> list[MethodInfo]:
        """Разбирает class-файл и возвращает список найденных методов."""
        magic = self._u4()
        if magic != self.MAGIC:
            raise ValueError(f"Неверный magic: 0x{magic:08X}, ожидался 0x{self.MAGIC:08X}")

        _minor = self._u2()
        _major = self._u2()
        self._parse_constant_pool()

        _access_flags = self._u2()
        _this_class = self._u2()
        _super_class = self._u2()

        # Interfaces
        iface_count = self._u2()
        self.offset += iface_count * 2

        # Fields
        field_count = self._u2()
        for _ in range(field_count):
            self._skip_field_or_method()

        # Methods
        method_count = self._u2()
        self.methods = []
        for _ in range(method_count):
            method = self._parse_method()
            if method:
                self.methods.append(method)

        return self.methods

    def _skip_field_or_method(self) -> None:
        """Пропускает field_info или method_info (без чтения Code)."""
        self.offset += 6  # access_flags(2) + name_index(2) + descriptor_index(2)
        attr_count = self._u2()
        for _ in range(attr_count):
            self.offset += 2  # attribute_name_index
            attr_len = self._u4()
            self.offset += attr_len

    def _parse_method(self) -> Optional[MethodInfo]:
        """Парсит method_info и извлекает Code-атрибут."""
        access_flags = self._u2()
        name_index = self._u2()
        descriptor_index = self._u2()
        name = self._get_utf8(name_index)
        descriptor = self._get_utf8(descriptor_index)

        method = MethodInfo(
            access_flags=access_flags,
            name=name,
            descriptor=descriptor,
        )

        attr_count = self._u2()
        for _ in range(attr_count):
            attr_name_index = self._u2()
            attr_len = self._u4()
            attr_name = self._get_utf8(attr_name_index)

            if attr_name == "Code":
                code_start = self.offset
                _max_stack = self._u2()
                _max_locals = self._u2()
                code_length = self._u4()
                bytecode = self._read_bytes(code_length)
                method.code_offset = code_start
                method.code_length = code_length
                method.bytecode = bytecode
                # Пропускаем exception_table и attributes внутри Code
                exc_count = self._u2()
                self.offset += exc_count * 8
                code_attr_count = self._u2()
                for _ in range(code_attr_count):
                    self.offset += 2
                    ca_len = self._u4()
                    self.offset += ca_len
            else:
                self.offset += attr_len

        return method


class BytecodePatcher:
    """
    Инжект байт-кода в class-файл.

    Реальный механизм защиты #4 — Runtime Self-Checks:
    Помимо Auth.class, проверки могут быть разбросаны по другим классам:
      - cloudstrike/beacon/BeaconC2.class — проверка при установке C2
      - cloudstrike/.../LicenseCheck.class — verify() вызывается из static-блока
      - common/License.class — проверка водяных знаков в лицензионном файле

    Каждый такой вызов нужно либо пропатчить, либо нейтрализовать
    на уровне вызова (NOP-нуть вызов метода).
    """

    TARGET_CLASS: str = "authorization/Auth.class"
    ICONST_1: int = 0x04
    IRETURN: int = 0xAC

    # Байт-код «всегда true»: iconst_1; ireturn
    ALWAYS_TRUE_BYTECODE: bytes = bytes([ICONST_1, IRETURN])

    @classmethod
    def patch(cls, extract_dir: Path) -> list[str]:
        """
        ------------------------------------------------------------------
        Finds and patches authorization/Auth.class:
        1. Parses class file
        2. Finds all boolean methods
        3. Replaces body of each with iconst_1; ireturn + NOP-padding
        4. NOP-padding preserves original code_length, so class file
           structure (offsets, attribute_length) stays valid.

        Returns names of patched methods.
        ------------------------------------------------------------------
        """
        auth_class_path = extract_dir / cls.TARGET_CLASS
        if not auth_class_path.exists():
            log.warning("%s not found — skipping bytecode patch", cls.TARGET_CLASS)
            return []

        data = bytearray(auth_class_path.read_bytes())

        parser = ClassFileParser(bytes(data))
        try:
            methods = parser.parse()
        except (ValueError, struct.error, IndexError) as exc:
            log.error("Failed to parse %s: %s", cls.TARGET_CLASS, exc)
            return []

        boolean_methods = [
            m for m in methods
            if any(m.descriptor.endswith(p) for p in ClassFileParser.BOOLEAN_RETURN_PATTERNS)
        ]

        patched_names: list[str] = []
        for method in boolean_methods:
            if method.bytecode and len(method.bytecode) >= 2:
                # code_offset points to max_stack (u2) inside Code attribute.
                # code_length (u4) sits at code_offset + 4.
                # First bytecode opcode starts at code_offset + 8.
                bytecode_start = method.code_offset + 8
                old_end = bytecode_start + method.code_length

                # Build new bytecode: iconst_1; ireturn; NOP-padded to original length.
                # This preserves code_length → no struct.pack_into needed,
                # attribute_length stays valid, no data realignment.
                new_code = cls.ALWAYS_TRUE_BYTECODE
                if method.code_length > 2:
                    new_code += b"\x00" * (method.code_length - 2)

                # In-place replacement — length unchanged, no bytearray reallocation
                data[bytecode_start:old_end] = new_code

                patched_names.append(method.name)
                log.info(
                    "Patched %s.%s(%s): %d bytes → iconst_1; ireturn + %d NOPs",
                    cls.TARGET_CLASS, method.name, method.descriptor,
                    method.code_length, method.code_length - 2,
                )

        if patched_names:
            auth_class_path.write_bytes(bytes(data))
            log.info("%s rewritten (%d methods patched)", cls.TARGET_CLASS, len(patched_names))
        else:
            log.warning("No boolean methods found in %s — structure may have changed", cls.TARGET_CLASS)

        return patched_names


# ===================================================================
# 4. TeamServer Launcher
# ===================================================================

class TeamServerLauncher:
    """
    Запуск TeamServer из модифицированного JAR.

    Реальный механизм защиты #5 — Runtime Integrity:
    Даже при пропатченном Auth.class, TeamServer может:
      - Проверять хеш JAR-файла в памяти
      - Сравнивать CRC32 или хеш-сумму resources/
      - Использовать JNI-библиотеки (.so / .dll) с проверкой подписи
      - Отправлять beacon на сервер лицензирования (cobaltstrike.com)
        при наличии сетевого доступа

    В лабораторной среде сеть изолирована, поэтому phone-home
    не представляет риска, но в реальном анализе это критичный вектор.
    """

    @staticmethod
    def launch(jar_path: Path, teamserver_args: list[str] | None = None) -> subprocess.Popen:
        """
        Launches TeamServer via java -jar.

        Checks for Java in PATH (8/11/17 all work).
        Uses no GC tuning flags — compatible with Java 8 through 21.
        """
        java_bin = shutil.which("java")
        if not java_bin:
            raise FileNotFoundError(
                "Java not found in PATH. Install JDK 8, 11, or 17."
            )

        cmd = [java_bin, "-jar", str(jar_path)]
        if teamserver_args:
            cmd.extend(teamserver_args)
        else:
            cmd.extend(["teamserver", "0.0.0.0", "password"])

        log.info("Launching TeamServer: %s", " ".join(cmd))
        process = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        # Drain stdout in a daemon thread to prevent pipe buffer deadlock
        threading.Thread(
            target=process.stdout.read,
            daemon=True,
            name="ts-stdout-drain",
        ).start()
        return process


# ===================================================================
# 5. Удаление файлов подписи (RSA/SF/DSA)
# ===================================================================

class SignatureFileRemover:
    """
    Удаление файлов цифровой подписи из META-INF/.

    Файлы:
      - *.SF  — signature file (содержит хеши MANIFEST.MF)
      - *.RSA — PKCS#7 detached signature
      - *.DSA — DSA-подпись (устаревший формат)
      - *.EC  — ECDSA-подпись

    Без этих файлов JVM не сможет сверить цепочку подписей,
    даже если код приложения пытается это сделать через JarFile API.

    Артефакт: штатные JAR от Fortra содержат ровно 3 файла подписи
    (MANIFEST.MF, COBALT.SF, COBALT.RSA). Отсутствие .SF/.RSA —
    сильный индикатор модификации.
    """

    SIGNATURE_EXTENSIONS: set[str] = {".sf", ".rsa", ".dsa", ".ec"}

    @classmethod
    def remove(cls, extract_dir: Path) -> list[str]:
        meta_inf = extract_dir / "META-INF"
        if not meta_inf.is_dir():
            return []

        removed: list[str] = []
        for entry in meta_inf.iterdir():
            if entry.suffix.lower() in cls.SIGNATURE_EXTENSIONS:
                entry.unlink()
                removed.append(entry.name)
                log.info("Удалён файл подписи: %s", entry.name)

        return removed


# ===================================================================
# 6. Основной пайплайн
# ===================================================================

class CobaltStrikeEmulator:
    """
    Оркестратор всего процесса эмуляции активации.

    Порядок операций:
      1. Распаковка JAR
      2. Удаление .SF/.RSA файлов
      3. Очистка MANIFEST.MF
      4. Патч байт-кода authorization/Auth.class
      5. Упаковка модифицированного JAR
      6. Опциональный запуск TeamServer
    """

    def __init__(
        self,
        jar_path: Path,
        output_dir: Path | None = None,
        run_teamserver: bool = False,
        teamserver_args: list[str] | None = None,
    ):
        self.jar_path = jar_path.resolve()
        self.output_dir = output_dir or Path(tempfile.mkdtemp(prefix="cs-emulator-"))
        self.run_teamserver = run_teamserver
        self.teamserver_args = teamserver_args

        self.extract_dir = self.output_dir / "extracted"
        self.patched_jar = self.output_dir / "cobaltstrike-patched.jar"
        self.teamserver_process: subprocess.Popen | None = None

    def run(self) -> Path:
        """Выполняет полный цикл эмуляции активации."""
        self._validate_jar()

        log.info("=== Cobalt Strike Activation Emulator ===")
        log.info("Исходный JAR: %s", self.jar_path)
        log.info("Выходная папка: %s", self.output_dir)

        # Шаг 1: Распаковка
        JarTool.unpack(self.jar_path, self.extract_dir)

        # Шаг 2: Удаление файлов подписи
        SignatureFileRemover.remove(self.extract_dir)

        # Шаг 3: Очистка MANIFEST.MF
        manifest = self.extract_dir / "META-INF" / "MANIFEST.MF"
        if manifest.exists():
            ManifestPatcher.patch(manifest)
        else:
            log.warning("MANIFEST.MF не найден — создаём пустой")
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text("Manifest-Version: 1.0\n")

        # Шаг 4: Патч байт-кода
        patched_methods = BytecodePatcher.patch(self.extract_dir)

        # Шаг 5: Упаковка
        JarTool.repack(self.extract_dir, self.patched_jar)

        # Шаг 6: Опциональный запуск
        if self.run_teamserver:
            self.teamserver_process = TeamServerLauncher.launch(
                self.patched_jar, self.teamserver_args
            )

        self._print_summary(patched_methods)
        return self.patched_jar

    def _validate_jar(self) -> None:
        if not self.jar_path.exists():
            raise FileNotFoundError(f"JAR-файл не найден: {self.jar_path}")
        if not self.jar_path.suffix.lower() == ".jar":
            raise ValueError(f"Ожидался .jar файл, получен: {self.jar_path.suffix}")
        if not zipfile.is_zipfile(self.jar_path):
            raise ValueError(f"Файл не является валидным ZIP/JAR: {self.jar_path}")

    def _print_summary(self, patched_methods: list[str]) -> None:
        log.info("=== Сводка ===")
        log.info("Пропатченный JAR: %s", self.patched_jar)
        if patched_methods:
            log.info("Модифицированные методы: %s", ", ".join(patched_methods))
        else:
            log.warning(
                "Методы не пропатчены. Проверьте структуру authorization/Auth.class вручную."
            )
        log.info(
            "Для запуска TeamServer выполните:\n"
            "  java -jar %s teamserver <host> <password>",
            self.patched_jar,
        )


# ===================================================================
# CLI
# ===================================================================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cobalt Strike 4.9 Activation Emulator — Lab Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры:
  python3 emulator.py --jar cobaltstrike.jar
  python3 emulator.py --jar cobaltstrike.jar --run --teamserver-args "0.0.0.0 pass123"
  python3 emulator.py --jar cobaltstrike.jar --output-dir ./patched-out
        """,
    )
    parser.add_argument(
        "--jar", required=True, type=Path,
        help="Путь к оригинальному cobaltstrike.jar",
    )
    parser.add_argument(
        "--output-dir", type=Path, default=None,
        help="Директория для выходных файлов (по умолчанию — временная)",
    )
    parser.add_argument(
        "--run", action="store_true",
        help="Запустить TeamServer после патча",
    )
    parser.add_argument(
        "--teamserver-args", nargs="*", default=None,
        help="Аргументы для TeamServer (по умолчанию: teamserver 0.0.0.0 password)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Подробный вывод",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    emulator = CobaltStrikeEmulator(
        jar_path=args.jar,
        output_dir=args.output_dir,
        run_teamserver=args.run,
        teamserver_args=args.teamserver_args,
    )

    try:
        emulator.run()
    except FileNotFoundError as e:
        log.error("Файл не найден: %s", e)
        sys.exit(1)
    except ValueError as e:
        log.error("Ошибка валидации: %s", e)
        sys.exit(1)
    except Exception as e:
        log.exception("Неожиданная ошибка: %s", e)
        sys.exit(1)


if __name__ == "__main__":
    main()


# ===================================================================
# DETECTION & FORENSICS REFERENCE
# ===================================================================
#
# Ниже — справочная информация о том, как обнаружить модифицированный
# Cobalt Strike в реальном анализе. Эти методы используются blue team
# и DFIR-специалистами.
#
# -------------------------------------------------------------------
# 1. Проверка целостности JAR-подписи
#
#   jarsigner -verify -verbose cobaltstrike.jar
#
#   Ожидаемый вывод для оригинала:
#     jar verified.
#   Для модифицированного:
#     jar is unsigned. (signatures missing or not parsable)
#
#   Также можно использовать:
#     keytool -list -printcert -jarfile cobaltstrike.jar
#
# -------------------------------------------------------------------
# 2. Сравнение хешей MANIFEST.MF с реальными файлами
#
#   import zipfile, hashlib
#   with zipfile.ZipFile("cobaltstrike.jar") as zf:
#       for entry in zf.infolist():
#           data = zf.read(entry.filename)
#           print(entry.filename, hashlib.sha256(data).hexdigest())
#
#   Сравнить с записями в META-INF/MANIFEST.MF.
#   Расхождение → модификация.
#
# -------------------------------------------------------------------
# 3. Статический анализ Auth.class
#
#   javap -c -p authorization/Auth.class | head -50
#
#   Наличие iconst_1; ireturn в boolean-методах (без какой-либо
#   другой логики) — признак патча. В оригинале метод содержит
#   десятки/сотни инструкций: загрузка констант, вызовы crypto API,
#   сравнения, ветвления.
#
# -------------------------------------------------------------------
# 4. Анализ структуры JAR
#
#   Отсутствие META-INF/*.SF и META-INF/*.RSA при наличии
#   META-INF/MANIFEST.MF — аномалия. Легальные JAR либо подписаны
#   полностью, либо не подписаны совсем (в этом случае нет ни .SF,
#   ни .RSA, ни digest-атрибутов в MANIFEST.MF).
#
# -------------------------------------------------------------------
# 5. Динамический анализ (Behavioural)
#
#   - При запуске TeamServer оригинал выводит строку с licensed to:
#     [*] Generating X509 certificate and keystore (for SSL)
#     Licensed to: <имя лицензиата> (<номер лицензии>)
#   - Модифицированная версия может не выводить эту строку,
#     либо выводить подставные данные.
#
#   - Wireshark/tcpdump: легальный TeamServer НЕ инициирует
#     сетевые соединения при запуске (phone-home), но может
#     проверять обновления. Исходящий трафик на *.cobaltstrike.com
#     до начала engagement — подозрительный признак.
#
# -------------------------------------------------------------------
# 6. YARA-правила
#
#   Пример сигнатуры на патченный Auth.class:
#
#   rule CobaltStrike_Patched_AuthClass {
#       strings:
#           $always_true = { 04 AC }  // iconst_1; ireturn
#       condition:
#           filesize < 10KB and
#           $always_true at 0  // если это единственный код в методе
#   }
#
#   Более надёжный подход — проверка энтропии метода:
#   метод из 2 байт в классе, который в оригинале > 50 байт.
#
# -------------------------------------------------------------------
# 7. Memory Forensics (Volatility / Rekall)
#
#   - Дамп heap TeamServer → поиск строк, указывающих на версию
#   - Проверка loaded classes: отсутствие signature-верификации
#     при наличии других подписанных классов
#   - Анализ JNI-библиотек (.so): проверка наличия tamper-защиты
#     (ptrace anti-debug, /proc/self/maps checks)
#
# -------------------------------------------------------------------
# 8. PE/ELF Analysis (cobaltstrike-client / teamserver binaries)
#
#   Версия 4.9 может поставляться с нативным лаунчером,
#   который проверяет подпись JAR до запуска JVM.
#   Анализ через: strings, objdump, ghidra/ida.
#
# ===================================================================

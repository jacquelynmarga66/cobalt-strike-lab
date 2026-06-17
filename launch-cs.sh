#!/bin/bash
# Cobalt Strike Launcher — кликни иконку → запустится TeamServer
#
# Ищет cobaltstrike.jar в:
#   1. Рядом с этим скриптом
#   2. ~/Загрузки/CobaltStrike-Cracked-main/Client/
#   3. ~/Загрузки/CobaltStrike4.9-main/
#
# Если JAR найден — патчит и запускает. Если нет — говорит, куда положить.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
EMULATOR="$SCRIPT_DIR/emulator.py"
HOST="${1:-0.0.0.0}"
PASSWORD="${2:-cobaltstrike}"

# Где искать JAR
POSSIBLE_JARS=(
    "$SCRIPT_DIR/cobaltstrike.jar"
    "$HOME/cobaltstrike.jar"
)

# Запускаем поиск JAR
FOUND_JAR=""
for jar in "${POSSIBLE_JARS[@]}"; do
    if [ -f "$jar" ]; then
        FOUND_JAR="$jar"
        break
    fi
done

# Если JAR не найден — сообщаем и ждём
if [ -z "$FOUND_JAR" ]; then
    zenity --error \
        --title="Cobalt Strike" \
        --text="cobaltstrike.jar не найден!\n\nПоложи файл cobaltstrike.jar в:\n  $SCRIPT_DIR/\n\nИли запусти:\n  python3 emulator.py --jar /путь/к/cobaltstrike.jar --run" \
        --width=500 2>/dev/null || \
    echo "ERROR: cobaltstrike.jar not found. Put it in $SCRIPT_DIR/"
    exit 1
fi

echo "[+] Found JAR: $FOUND_JAR"
echo "[+] Starting emulator..."

cd "$SCRIPT_DIR"
python3 "$EMULATOR" --jar "$FOUND_JAR" --run --output-dir "$SCRIPT_DIR/output" --teamserver-args "$HOST" "$PASSWORD"

echo "[+] TeamServer stopped."
read -p "Нажми Enter чтобы закрыть..."

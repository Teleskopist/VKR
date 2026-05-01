/*
 * main.cpp — DenStream на данных IoT-23 (Threat Hunting)
 *
 * Вход:  bin/iot23_normalized.csv
 *        Колонки: duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts,
 *                 bytes_ratio, pkt_size_orig, pkt_size_resp, true_label
 *        Первая строка — заголовок.
 *        Числовые признаки уже прошли log1p + MinMax → [0,1].
 *
 * Выход (в bin/):
 *   assignments.csv   — per-point: cluster_id, is_potential, true_label
 *   p-clusters.csv    — итоговые p-кластеры: centroid(8d), weight, drifted
 *   o-clusters.csv    — итоговые o-кластеры: centroid(8d), weight, drifted,
 *                       persistence_score
 */

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
#include <stdexcept>

// ── Windows UTF-8 console + redirection setup ────────────────────────────────
// Two separate problems on Windows:
//
//  (a) When output goes to an actual console, Windows decodes bytes with the
//      OEM codepage (cp866, cp1251, …) unless SetConsoleOutputCP(CP_UTF8) is
//      called. Without it, Cyrillic and box-drawing chars render as garbage.
//
//  (b) When output is REDIRECTED to a file (`prog > res.txt`), the console
//      codepage is irrelevant — but the C runtime, by default, opens stdout
//      in text mode. Text mode on Windows performs LF → CRLF translation
//      and, depending on locale, can mangle multi-byte UTF-8 sequences.
//      Switching stdout/stderr to BINARY mode via _setmode passes the raw
//      UTF-8 bytes through untouched, which is what we want — the source
//      strings are already UTF-8.
//
// Both calls are no-ops outside Windows (the #ifdef strips them at compile
// time), so Linux/macOS builds are unaffected.
#ifdef _WIN32
#  include <windows.h>
#  include <io.h>
#  include <fcntl.h>
#endif

#include "../include/DenStream.hpp"
#include "../include/CSVReader.hpp"

static const std::string INPUT_FILE    = "iot23_normalized.csv";
static const std::string ASSIGN_FILE   = "assignments.csv";
static const std::string P_CLUST_FILE  = "p-clusters.csv";
static const std::string O_CLUST_FILE  = "o-clusters.csv";

// Число признаков (без колонки true_label)
static const size_t N_FEATURES = 8;

// Имена признаков (порядок совпадает с заголовком CSV)
static const char* FEAT_NAME[N_FEATURES] = {
    "duration", "orig_bytes",    "resp_bytes",
    "orig_pkts", "resp_pkts",    "bytes_ratio",
    "pkt_size_orig", "pkt_size_resp"
};

// Описания признаков для текстовых объяснений
static const char* FEAT_RU[N_FEATURES] = {
    "длительность соединения",
    "объём исходящих данных (байт)",
    "объём входящих данных (байт)",
    "число исходящих пакетов",
    "число входящих пакетов",
    "соотношение байт upload/download",
    "средний размер исходящего пакета",
    "средний размер входящего пакета"
};

// Интервал периодических снимков профилей (количество обработанных точек)
static const size_t PROFILE_INTERVAL = 10000;

// ── Вспомогательные функции профилирования и объяснений ─────────────────────

// Текстовое описание характерного поведения трафика в кластере.
// Значения центроида нормализованы в [0, 1].
// Параметр is_mal: для вредоносных кластеров добавляются threat-hunting
// уточнения (сканирование, эксфильтрация, DDoS и т.д.). Для доброкачественных
// кластеров используются нейтральные описания формы трафика — иначе пользователь
// читает «признак сканирования» рядом с кластером, помеченным как 100% benign.
static std::string buildProfileDescription(const ClusterProfile& prof, bool is_mal)
{
    const auto& m = prof.mean;
    // Индексы: 0=dur 1=obytes 2=rbytes 3=opkts 4=rpkts 5=bratio 6=psz_o 7=psz_r

    std::vector<std::string> traits;

    // Длительность соединений
    if      (m[0] < 0.03)  traits.push_back("очень короткие соединения");
    else if (m[0] > 0.30)  traits.push_back("длительные соединения");
    else                   traits.push_back("соединения средней длительности");

    // Объём переданных данных
    if (m[1] < 0.02 && m[2] < 0.02) {
        traits.push_back(is_mal
            ? "минимальный объём данных (признак сканирования)"
            : "минимальный объём данных");
    } else {
        if (m[1] > 0.25) traits.push_back(is_mal
            ? "большой объём исходящих данных (возможна эксфильтрация)"
            : "большой объём исходящих данных");
        if (m[2] > 0.25) traits.push_back(is_mal
            ? "большой объём входящих данных (возможна загрузка ПО)"
            : "большой объём входящих данных");
    }

    // Число пакетов — флуд/DDoS
    if (m[3] > 0.40 || m[4] > 0.40)
        traits.push_back(is_mal
            ? "очень высокое число пакетов (возможен флуд/DDoS)"
            : "очень высокое число пакетов");
    else if (m[3] > 0.20)
        traits.push_back("высокое число исходящих пакетов");
    else if (m[4] > 0.20)
        traits.push_back("высокое число входящих пакетов");

    // Асимметрия потока
    if (m[5] > 0.40)
        traits.push_back("сильное преобладание исходящего трафика (upload)");
    else if (m[5] < 0.01 && m[2] > 0.05)
        traits.push_back("сильное преобладание входящего трафика (download)");

    // Размер пакетов
    if (m[6] < 0.03 && m[7] < 0.03)
        traits.push_back("малый размер пакетов (заголовки без полезной нагрузки)");
    else if (m[6] > 0.50)
        traits.push_back("крупные исходящие пакеты (передача данных)");
    else if (m[7] > 0.50)
        traits.push_back("крупные входящие пакеты (получение данных)");

    if (traits.empty())
        traits.push_back("смешанный профиль трафика");

    std::string result;
    for (size_t i = 0; i < traits.size(); ++i) {
        if (i > 0) result += "; ";
        result += traits[i];
    }
    return result;
}

// Периодический краткий снимок: число кластеров + топ по весу
static void printPeriodicSnapshot(size_t processed,
                                   const std::vector<MicroCluster>& pcls,
                                   const std::vector<MicroCluster>& ocls)
{
    std::cout << "\n[Профиль @ " << processed << " точек]"
              << "  P-кластеров: " << pcls.size()
              << "  O-кластеров: " << ocls.size() << "\n";

    // Вывести до 5 крупнейших p-кластеров
    std::vector<const MicroCluster*> sorted_p;
    for (const auto& mc : pcls) sorted_p.push_back(&mc);
    std::sort(sorted_p.begin(), sorted_p.end(),
              [](const MicroCluster* a, const MicroCluster* b) {
                  return a->weight() > b->weight();
              });
    size_t show = std::min<size_t>(sorted_p.size(), 5);
    for (size_t k = 0; k < show; ++k) {
        const auto& mc = *sorted_p[k];
        const auto& lbs = mc.labels();
        std::string dom; size_t dom_cnt = 0, total_lb = 0;
        for (const auto& [lk, lv] : lbs) {
            total_lb += lv;
            if (lv > dom_cnt) { dom_cnt = lv; dom = lk; }
        }
        double pur = total_lb > 0 ? 100.0 * dom_cnt / total_lb : 0.0;
        std::cout << std::fixed << std::setprecision(0)
                  << "  P#" << mc.id
                  << "  w=" << mc.weight()
                  << "  " << dom << "(" << pur << "%)\n";
    }
}

// Таблица статистики кластера: среднее, мин, макс, дисперсия
static void printFullProfile(const ClusterProfile& prof)
{
    const char* ctype = prof.is_potential ? "P-кластер" : "O-кластер";
    std::cout << ctype << " #" << prof.id
              << "  (вес=" << std::fixed << std::setprecision(1)
              << prof.total_weight << ",  "
              << prof.dominant_label << "  "
              << std::setprecision(1) << prof.dominant_purity * 100 << "%)\n";

    std::cout << std::left
              << "  " << std::setw(28) << "Признак"
              << std::right
              << std::setw(10) << "Среднее"
              << std::setw(10) << "Мин"
              << std::setw(10) << "Макс"
              << std::setw(12) << "Дисперсия" << "\n";
    std::cout << "  " << std::string(70, '-') << "\n";

    for (size_t i = 0; i < N_FEATURES; ++i) {
        std::cout << std::left
                  << "  " << std::setw(28) << FEAT_NAME[i]
                  << std::right << std::fixed << std::setprecision(5)
                  << std::setw(10) << prof.mean[i]
                  << std::setw(10) << prof.feat_min[i]
                  << std::setw(10) << prof.feat_max[i]
                  << std::setw(12) << prof.feat_var[i] << "\n";
    }

    bool is_mal = prof.dominant_label.find("Malicious") != std::string::npos
               || prof.dominant_label.find("malicious") != std::string::npos;
    std::cout << "  Профиль: " << buildProfileDescription(prof, is_mal) << "\n";
}

// Краткая интерпретация признака в зависимости от направления отклонения.
// Для вредоносных кластеров возвращается threat-hunting интерпретация
// (C2, эксфильтрация, DDoS и т.д.). Для доброкачественных кластеров
// используется нейтральное описание формы трафика без угрозо-ориентированных
// формулировок — иначе пользователь читает «возможна C2-активность» рядом
// с кластером, помеченным как 100% benign, и это вводит в заблуждение.
static const char* featureHint(size_t feat_idx, bool above_mean, bool is_mal)
{
    if (!is_mal) {
        switch (feat_idx) {
            case 0: return above_mean
                ? "длительное соединение — устойчивая сессия или фоновый сервис"
                : "очень короткое соединение — типично для одиночных запросов";
            case 1: return above_mean
                ? "большой объём исходящих данных — крупная передача от клиента"
                : "минимум исходящих данных — короткий запрос без полезной нагрузки";
            case 2: return above_mean
                ? "большой объём входящих данных — крупный ответ от сервера"
                : "минимальный ответ сервера — короткий ответ или ACK";
            case 3: return above_mean
                ? "много исходящих пакетов — активный обмен со стороны клиента"
                : "малое число исходящих пакетов — короткое взаимодействие";
            case 4: return above_mean
                ? "много входящих пакетов — активный поток ответов от сервера"
                : "малое число ответных пакетов — короткий или односторонний обмен";
            case 5: return above_mean
                ? "преобладание upload — клиент передаёт больше, чем получает"
                : "преобладание download — клиент получает больше, чем передаёт";
            case 6: return above_mean
                ? "крупные исходящие пакеты — пакеты заполнены полезной нагрузкой"
                : "мелкие исходящие пакеты — преимущественно служебный трафик";
            case 7: return above_mean
                ? "крупные входящие пакеты — пакеты заполнены полезной нагрузкой"
                : "мелкие входящие пакеты — преимущественно служебный трафик";
            default: return above_mean ? "значение выше среднего по кластеру"
                                       : "значение ниже среднего по кластеру";
        }
    }
    switch (feat_idx) {
        case 0: return above_mean
            ? "длительное соединение → возможна C2-активность или постоянная сессия"
            : "очень короткое соединение → характерно для зондирования портов или SYN-сканирования";
        case 1: return above_mean
            ? "большой объём исходящих данных → признак возможной эксфильтрации"
            : "минимум исходящих данных → типично для сканирующих или зондирующих запросов";
        case 2: return above_mean
            ? "большой объём входящих данных → возможна загрузка ВПО или ответ C2"
            : "минимальный ответ сервера → возможен закрытый порт или отклонённый запрос";
        case 3: return above_mean
            ? "много исходящих пакетов → возможен флуд или DDoS-трафик"
            : "поток состоит из малого количества пакетов → характерно для «пробных» соединений";
        case 4: return above_mean
            ? "много входящих пакетов → возможна амплификационная или отражательная атака"
            : "малое число ответных пакетов → минимальный или отсутствующий ответ сервера";
        case 5: return above_mean
            ? "сильное преобладание upload → паттерн эксфильтрации данных"
            : "сильное преобладание download → возможна загрузка с C2 или drive-by download";
        case 6: return above_mean
            ? "крупные исходящие пакеты → массовая передача данных или загрузка файла"
            : "мелкие исходящие пакеты → только заголовки, без полезной нагрузки";
        case 7: return above_mean
            ? "крупные входящие пакеты → массовая доставка данных клиенту"
            : "мелкие входящие пакеты → ACK отклонения или минимальный ответ";
        default: return above_mean ? "значение выше среднего по кластеру"
                                   : "значение ниже среднего по кластеру";
    }
}

struct ActivityContext {
    std::string              finding;   // полное предложение для раздела 1
    std::string              type;      // краткая номинативная форма для раздела 4
    std::vector<std::string> threats;
    std::vector<std::string> immediate;
    std::vector<std::string> shortterm;
    std::vector<std::string> extra;
};

static ActivityContext buildActivityContext(const std::string& pd, bool is_mal)
{
    ActivityContext ctx;

    // Категория активности выбирается на основе формы трафика (pd), но
    // ВСЕ угрозоориентированные категории (сканирование, эксфильтрация,
    // загрузка ПО, DDoS, C2) допускаются ТОЛЬКО когда кластер доминирующе
    // вредоносен. Иначе любой длинный или объёмный легитимный поток будет
    // ошибочно подписан как «эксфильтрация» или «загрузка ВПО» — это
    // вводит в заблуждение и засоряет триаж. Для доминирующе доброкачественных
    // кластеров используется ветка "benign", независимо от того, что говорит
    // форма трафика.
    std::string key;
    if (is_mal) {
        if      (pd.find("сканирования")  != std::string::npos) key = "scanning";
        else if (pd.find("эксфильтрац")   != std::string::npos) key = "exfil";
        else if (pd.find("загрузка ПО")   != std::string::npos) key = "download";
        else if (pd.find("флуд/DDoS")     != std::string::npos) key = "ddos";
        else if (pd.find("длительные")    != std::string::npos) key = "c2";
        else                                                     key = "unknown";
    } else {
        key = "benign";
    }

    if (key == "scanning") {
        ctx.finding = "Наблюдаемый поток с высокой вероятностью соответствует "
                      "автоматизированной активности сканирования (reconnaissance), "
                      "направленной на выявление доступных сервисов или уязвимых узлов.";
        ctx.type    = "автоматизированное сетевое сканирование (reconnaissance)";
        ctx.threats   = {"выявление открытых портов и сервисов",
                         "подготовка к последующей атаке (эксплуатация уязвимостей)",
                         "масштабирование атаки при успешном обнаружении целей"};
        ctx.immediate = {"идентифицировать источник трафика (IP, хост, пользователь)",
                         "проверить наличие аналогичных потоков (паттерн сканирования)",
                         "ограничить или временно заблокировать источник при отсутствии доверия"};
        ctx.shortterm = {"проверить логи IDS/IPS и firewall",
                         "сопоставить активность с известными сигнатурами сканирования",
                         "провести анализ хоста-источника (EDR / антивирус)"};
        ctx.extra     = {"проверить, не относится ли источник к легитимным инструментам "
                         "(Nmap, мониторинг, DevOps)"};
    } else if (key == "exfil") {
        ctx.finding = "Наблюдаемый поток демонстрирует признаки эксфильтрации данных: "
                      "значительный объём исходящего трафика характерен для передачи "
                      "данных на внешний контролируемый сервер.";
        ctx.type    = "эксфильтрация данных";
        ctx.threats   = {"утечка конфиденциальных данных во внешний адрес",
                         "нарушение требований соответствия (GDPR, PCI DSS)",
                         "ущерб репутации и финансовые потери"};
        ctx.immediate = {"немедленно заблокировать исходящий поток на уровне firewall",
                         "изолировать хост-источник от сети",
                         "уведомить SOC / CISO"};
        ctx.shortterm = {"извлечь и проанализировать полезную нагрузку через DLP / CASB",
                         "проверить учётные данные пользователей на хосте-источнике",
                         "выполнить форензику: образ диска, артефакты памяти"};
        ctx.extra     = {"уведомить DPO / юридическую службу в случае утечки PII / PCI"};
    } else if (key == "download") {
        ctx.finding = "Наблюдаемый поток указывает на загрузку вредоносного ПО или "
                      "доставку C2-полезной нагрузки на конечное устройство.";
        ctx.type    = "загрузка вредоносного ПО или C2-полезной нагрузки";
        ctx.threats   = {"компрометация конечного устройства",
                         "установка бэкдора или трояна удалённого доступа",
                         "горизонтальное распространение внутри сети"};
        ctx.immediate = {"заблокировать соединение с целевым адресом",
                         "изолировать конечное устройство до завершения проверки"};
        ctx.shortterm = {"отправить образцы файлов в песочницу (sandbox)",
                         "запустить полное сканирование EDR / антивируса",
                         "проверить persistence-механизмы (автозагрузка, задачи планировщика)"};
        ctx.extra     = {"проверить смежные хосты на наличие аналогичных признаков заражения"};
    } else if (key == "ddos") {
        ctx.finding = "Наблюдаемый поток соответствует паттерну DDoS-атаки или флуда: "
                      "высокое число пакетов при малом объёме данных.";
        ctx.type    = "DDoS-атака / флуд";
        ctx.threats   = {"перегрузка и недоступность сервиса",
                         "маскировка иных вредоносных действий за шумовым трафиком",
                         "ущерб SLA и репутационный урон"};
        ctx.immediate = {"включить rate-limiting для источника на периметре",
                         "проверить доступность целевого сервиса"};
        ctx.shortterm = {"активировать Anti-DDoS / scrubbing при наличии",
                         "уведомить upstream-провайдера о нежелательном трафике",
                         "проверить, не является ли устройство-источник участником ботнета"};
        ctx.extra     = {"оценить целесообразность маршрутизации через CDN / WAF"};
    } else if (key == "c2") {
        ctx.finding = "Наблюдаемый поток соответствует C2-беаконингу: "
                      "длительное соединение с периодической активностью характерно "
                      "для канала командования и управления.";
        ctx.type    = "C2-беаконинг или постоянный канал управления";
        ctx.threats   = {"постоянный канал управления скомпрометированным хостом",
                         "возможность выполнения произвольных команд на устройстве",
                         "риск горизонтального распространения в сети"};
        ctx.immediate = {"изолировать скомпрометированный хост от сети",
                         "заблокировать IP / домен C2-сервера (firewall / DNS)"};
        ctx.shortterm = {"извлечь JA3, SNI и DNS-запросы из совпадающих потоков",
                         "проверить IoC в TI-фидах",
                         "провести полный анализ хоста (память, диск, сеть)"};
        ctx.extra     = {"выполнить threat hunting по всей сети на аналогичные C2-паттерны"};
    } else if (key == "benign") {
        ctx.finding = "Наблюдаемый поток соответствует нормальному базовому профилю "
                      "устройства. Отклонений от ожидаемого поведения не выявлено.";
        ctx.type    = "нормальный базовый трафик устройства";
        ctx.threats   = {"незначительное — соответствует нормальному базовому профилю"};
        ctx.immediate = {"занести профиль в whitelist и продолжить плановый мониторинг"};
        ctx.shortterm = {"настроить алерты на centroid drift от текущего базового профиля"};
        ctx.extra     = {"периодически сравнивать актуальный профиль с эталонным"};
    } else {
        ctx.finding = "Наблюдаемый поток соответствует вредоносному профилю. "
                      "Точная классификация активности не определена.";
        ctx.type    = "неклассифицированная вредоносная сетевая активность";
        ctx.threats   = {"неизвестная вредоносная активность требует ручного анализа"};
        ctx.immediate = {"идентифицировать источник трафика и провести ручной разбор потока"};
        ctx.shortterm = {"сравнить с известными сигнатурами атак в SIEM / TI-фидах"};
        ctx.extra     = {"при необходимости передать образец трафика для экспертного анализа"};
    }
    return ctx;
}

// Форматированная интерпретация принадлежности потока кластеру
static std::string generateTextExplanation(
    const std::vector<double>& x,
    const ClusterProfile& prof,
    const std::vector<FeatureContrib>& top_c)
{
    std::ostringstream ss;
    const std::string SEP_THICK(62, '=');
    const std::string SEP_THIN(50, '-');

    bool is_mal = prof.dominant_label.find("Malicious") != std::string::npos
               || prof.dominant_label.find("malicious") != std::string::npos;
    const char* ctype_ru = prof.is_potential ? "стабильный P-кластер" : "O-кластер (кандидат)";

    std::string risk_level;
    if      (is_mal && prof.dominant_purity >= 0.8) risk_level = "Высокий";
    else if (is_mal)                                 risk_level = "Средний";
    else                                             risk_level = "Низкий";

    std::string profile_desc = buildProfileDescription(prof, is_mal);
    ActivityContext ctx = buildActivityContext(profile_desc, is_mal);

    // ── Header ──────────────────────────────────────────────────────────────
    ss << "\n" << SEP_THICK << "\n";
    ss << "ИНТЕРПРЕТАЦИЯ КЛАСТЕРИЗАЦИИ СЕТЕВОГО ПОТОКА\n";
    ss << SEP_THICK << "\n";

    // ── 1. Краткое резюме ────────────────────────────────────────────────────
    ss << SEP_THIN << "\n";
    ss << "1. КРАТКОЕ РЕЗЮМЕ\n";
    ss << SEP_THIN << "\n";
    ss << "Поток классифицирован как: " << prof.dominant_label << "\n";
    ss << "Кластер: " << prof.id << " (" << ctype_ru << ")\n";
    ss << std::fixed << std::setprecision(1)
       << "Доля потоков с меткой «" << prof.dominant_label
       << "» из всех потоков данного кластера: "<< prof.dominant_purity * 100 << "%\n";
    ss << "Уровень риска: " << risk_level << "\n";
    ss << "Ключевой вывод:\n";
    ss << ctx.finding << "\n";

    // ── 2. Контекст и поведение потока ──────────────────────────────────────
    ss << SEP_THIN << "\n";
    ss << "2. КОНТЕКСТ И ПОВЕДЕНИЕ ПОТОКА\n";
    ss << SEP_THIN << "\n";
    ss << "Характеристика кластера:\n";
    {
        std::string pd = profile_desc;
        size_t pos;
        while ((pos = pd.find("; ")) != std::string::npos) {
            ss << "- " << pd.substr(0, pos) << "\n";
            pd = pd.substr(pos + 2);
        }
        if (!pd.empty()) ss << "- " << pd << "\n";
    }

    // ── 3. Обоснование решения ───────────────────────────────────────────────
    ss << SEP_THIN << "\n";
    ss << "3. ОБОСНОВАНИЕ РЕШЕНИЯ\n";
    ss << SEP_THIN << "\n";
    ss << "Наиболее значимые признаки:\n";
    for (const auto& fc : top_c) {
        std::string fname = FEAT_RU[fc.idx];
        if (!fname.empty()) fname[0] = (char)std::toupper((unsigned char)fname[0]);
        ss << fname << "\n"
           << std::setprecision(5)
           << "- Значение:   " << x[fc.idx]         << "\n"
           << "- Центроид:   " << prof.mean[fc.idx]  << "\n"
           << "- Отклонение: " << fc.deviation       << "\n"
           << "Интерпретация: " << featureHint(fc.idx, fc.above_mean, is_mal) << "\n";
    }

    // ── 4. Оценка риска и последствий ───────────────────────────────────────
    ss << SEP_THIN << "\n";
    ss << "4. ОЦЕНКА РИСКА И ПОСЛЕДСТВИЙ\n";
    ss << SEP_THIN << "\n";
    ss << "Вероятная природа активности: " << ctx.type << "\n";
    ss << "Потенциальные угрозы:\n";
    for (const auto& t : ctx.threats)
        ss << "- " << t << "\n";

    // ── 5. Рекомендации ──────────────────────────────────────────────────────
    ss << SEP_THIN << "\n";
    ss << "5. РЕКОМЕНДАЦИИ\n";
    ss << SEP_THIN << "\n";
    ss << "При текущей оценке (" << risk_level << " риск):\n";
    ss << "Немедленно:\n";
    for (const auto& r : ctx.immediate) ss << "- " << r << "\n";
    if (!ctx.shortterm.empty()) {
        ss << "Краткосрочно:\n";
        for (const auto& r : ctx.shortterm) ss << "- " << r << "\n";
    }
    if (!ctx.extra.empty()) {
        ss << "Дополнительно:\n";
        for (const auto& r : ctx.extra) ss << "- " << r << "\n";
    }

    return ss.str();
}

int main()
{
#ifdef _WIN32
    // Switch the Windows console to UTF-8 so Cyrillic and box-drawing
    // characters render correctly when running interactively.
    SetConsoleOutputCP(CP_UTF8);

    // Switch stdout/stderr to binary mode. This stops the C runtime from
    // doing LF → CRLF translation (and any other text-mode munging) that
    // can corrupt UTF-8 bytes when the program's output is redirected to
    // a file with `>` or `>>`. Source strings are already UTF-8 byte
    // sequences; binary mode lets them flow through unchanged.
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif

    // ── открыть входной файл ───────────────────────────────────────────────
    std::ifstream fin(INPUT_FILE);
    if (!fin.is_open()) {
        std::cerr << "Ошибка: не удалось открыть " << INPUT_FILE << "\n"
                  << "Запустите сначала preprocess.py из папки bin/\n";
        return 1;
    }

    DenStreamParams params;
    DenStream denstream(params);

    std::ofstream fassign(ASSIGN_FILE);
    fassign << "cluster_id,is_potential,true_label\n";

    std::string line;
    // пропустить заголовок
    std::getline(fin, line);

    long long t = 0;
    size_t total = 0, skipped = 0;

    // Первая точка (вектор признаков), отнесённая к каждому кластеру —
    // используется для текстового объяснения в конце
    std::unordered_map<int, std::vector<double>> example_points;

    while (std::getline(fin, line)) {
        if (line.empty()) continue;

        auto tokens = splitCSV(line);
        if (tokens.size() < N_FEATURES + 1) { ++skipped; continue; }

        std::vector<double> x(N_FEATURES);
        bool ok = true;
        for (size_t i = 0; i < N_FEATURES; ++i) {
            try {
                x[i] = std::stod(tokens[i]);
            } catch (...) {
                ok = false; break;
            }
        }
        if (!ok) { ++skipped; continue; }

        std::string true_label = tokens[N_FEATURES];
        // убрать пробелы
        while (!true_label.empty() && (true_label.front()==' '||true_label.front()=='\r'))
            true_label.erase(true_label.begin());
        while (!true_label.empty() && (true_label.back()==' '||true_label.back()=='\r'))
            true_label.pop_back();

        // Normalize label capitalization: "benign" → "Benign", "malicious" → "Malicious"
        if (!true_label.empty())
            true_label[0] = (char)std::toupper((unsigned char)true_label[0]);

        Point p(x, static_cast<double>(t++));
        p.label = true_label;

        AssignResult res = denstream.process(p);

        fassign << res.cluster_id << ","
                << (res.is_potential ? 1 : 0) << ","
                << true_label << "\n";

        // Сохранить первую точку для каждого кластера (для объяснения)
        if (example_points.find(res.cluster_id) == example_points.end())
            example_points[res.cluster_id] = x;

        ++total;
        if (total % 5000 == 0)
            std::cerr << "  processed " << total << " points …\n";

        // Периодический снимок профилей кластеров
        if (total % PROFILE_INTERVAL == 0)
            printPeriodicSnapshot(total,
                                  denstream.getPotentialClusters(),
                                  denstream.getOutlierClusters());
    }

    fin.close();
    fassign.close();

    std::cerr << "Processed: " << total << " rows, skipped: " << skipped << "\n";

    // ── вывести итоговые кластеры ─────────────────────────────────────────
    const auto& pcls = denstream.getPotentialClusters();
    const auto& ocls = denstream.getOutlierClusters();

    std::cout << "\n=== P-кластеры (устойчивое поведение): " << pcls.size() << " ===\n";
    {
        std::ofstream fp(P_CLUST_FILE);
        // заголовок: id, 8 координат центроида, weight, drifted
        fp << "id,dur,obytes,rbytes,opkts,rpkts,bratio,psz_o,psz_r,weight,drifted\n";
        for (const auto& mc : pcls) {
            auto c = mc.centroid();
            fp << mc.id;
            for (double v : c) fp << "," << v;
            fp << "," << mc.weight() << "," << (mc.drifted ? 1 : 0) << "\n";

            std::cout << "  ID=" << mc.id
                      << "  w=" << mc.weight()
                      << "  drifted=" << mc.drifted;
            auto& lbs = mc.labels();
            size_t total_lb = 0;
            for (auto& [k,v] : lbs) total_lb += v;
            for (auto& [k,v] : lbs)
                std::cout << "  " << k << ":" << 100.0*v/total_lb << "%";
            std::cout << "\n";
        }
    }

    std::cout << "\n=== O-кластеры (выбросы / кандидаты): " << ocls.size() << " ===\n";
    std::cout << "  (Примечание: ID o-кластеров начинаются с 1000 — DenStream\n"
                 "   назначает новым o-кластерам ID = 1000+N, N = 0,1,2,...\n"
                 "   Это гарантирует, что ID o-кластеров никогда не пересекаются\n"
                 "   с ID p-кластеров, которые начинаются с 0.)\n";
    {
        std::ofstream fo(O_CLUST_FILE);
        fo << "id,dur,obytes,rbytes,opkts,rpkts,bratio,psz_o,psz_r,weight,drifted,persistence\n";
        for (const auto& mc : ocls) {
            auto c = mc.centroid();
            double ps = mc.persistenceScore();
            fo << mc.id;
            for (double v : c) fo << "," << v;
            fo << "," << mc.weight() << "," << (mc.drifted ? 1 : 0)
               << "," << ps << "\n";

            auto& lbs = mc.labels();
            size_t total_lb = 0;
            std::string dom_lbl; size_t dom_cnt = 0;
            for (const auto& [k,v] : lbs) {
                total_lb += v;
                if (v > dom_cnt) { dom_cnt = v; dom_lbl = k; }
            }
            bool is_benign_dom = dom_lbl.find("Benign") != std::string::npos
                              || dom_lbl.find("benign") != std::string::npos;
            // Not suspicious if dominant label is benign — marking it would be misleading
            bool suspicious = (ps > params.persistence_threshold) && !is_benign_dom;
            if (suspicious)
                std::cout << "  [!SUSPICIOUS] ";
            else
                std::cout << "  ";
            std::cout << "ID=" << mc.id
                      << "  w=" << mc.weight()
                      << "  persistence=" << ps;
            for (const auto& [k,v] : lbs)
                std::cout << "  " << k << ":" << 100.0*v/total_lb << "%";
            std::cout << "\n";
        }
    }

    std::cout << "\nФайлы сохранены: " << ASSIGN_FILE
              << ", " << P_CLUST_FILE << ", " << O_CLUST_FILE << "\n";

    // ── Статистические профили кластеров ─────────────────────────────────────
    std::cout << "\n" << std::string(62, '=') << "\n";
    std::cout << "  СТАТИСТИЧЕСКИЕ ПРОФИЛИ КЛАСТЕРОВ\n";
    std::cout << "  (среднее | мин | макс | дисперсия по каждому признаку)\n";
    std::cout << std::string(62, '=') << "\n";

    std::cout << "\n--- P-кластеры (устойчивые) ---\n\n";
    for (const auto& mc : pcls) {
        ClusterProfile prof = mc.buildProfile(true);
        printFullProfile(prof);
        std::cout << "\n";
    }

    std::cout << "\n--- O-кластеры (кандидаты на выброс) ---\n\n";
    for (const auto& mc : ocls) {
        ClusterProfile prof = mc.buildProfile(false);
        printFullProfile(prof);
        std::cout << "\n";
    }

    // ── Объяснения принадлежности потоков кластерам ───────────────────────────
    std::cout << "\n" << std::string(62, '=') << "\n";
    std::cout << "  ОБЪЯСНЕНИЯ ПРИНАДЛЕЖНОСТИ ПОТОКОВ К КЛАСТЕРАМ\n";
    std::cout << "  (по одному представительному потоку на кластер)\n";
    std::cout << std::string(62, '=') << "\n";

    for (const auto& mc : pcls) {
        auto it = example_points.find(mc.id);
        if (it == example_points.end()) continue;
        ClusterProfile prof = mc.buildProfile(true);
        auto top_c = mc.explainPoint(it->second, 3);
        std::cout << generateTextExplanation(it->second, prof, top_c);
    }

    for (const auto& mc : ocls) {
        auto it = example_points.find(mc.id);
        if (it == example_points.end()) continue;
        ClusterProfile prof = mc.buildProfile(false);
        // Skip benign-dominant o-clusters: showing them as threats would be misleading
        bool is_benign_dom = prof.dominant_label.find("Benign") != std::string::npos
                          || prof.dominant_label.find("benign") != std::string::npos;
        if (is_benign_dom) continue;
        auto top_c = mc.explainPoint(it->second, 3);
        std::cout << generateTextExplanation(it->second, prof, top_c);
    }

    return 0;
}

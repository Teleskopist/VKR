#pragma once
#include <vector>
#include <unordered_map>
#include <string>
#include <cstddef>

#include "Point.hpp"

// ── Объяснение принадлежности точки кластеру ────────────────────────────────

// Вклад отдельного признака в решение о принадлежности точки кластеру.
// Признаки сортируются по убыванию z_score: наибольший z-score означает,
// что именно этот признак сильнее всего повлиял на расстояние до центроида.
struct FeatureContrib {
    size_t idx;        // индекс признака в векторе x
    double deviation;  // |x_i - centroid_i|  — абсолютное отклонение
    double z_score;    // deviation / std_dev  — нормированное отклонение
    bool   above_mean; // true → значение признака выше центроида кластера
};

// Статистический профиль кластера: среднее, мин, макс, дисперсия по каждому признаку.
struct ClusterProfile {
    int                 id;
    bool                is_potential;    // true → p-кластер, false → o-кластер
    double              total_weight;
    std::vector<double> mean;            // центроид (среднее взвешенное)
    std::vector<double> feat_min;        // минимальные наблюдавшиеся значения
    std::vector<double> feat_max;        // максимальные наблюдавшиеся значения
    std::vector<double> feat_var;        // дисперсия по каждому признаку
    std::string         dominant_label;  // наиболее частая метка класса
    double              dominant_purity; // её доля [0, 1]
};

// ── Микрокластер DenStream ───────────────────────────────────────────────────

class MicroCluster {
public:
    explicit MicroCluster(const Point& p, int id = -1);

    int  id;       // уникальный идентификатор кластера
    bool drifted;

    void decay(double current_time, double lambda);
    bool tryMerge(const Point& p, double epsilon);
    bool isCore(double mu, double beta) const;
    bool isAlive(double mu, double beta) const;

    std::vector<double> centroid() const;
    double weight() const;
    double radius(double epsilon) const;
    double persistenceScore() const;
    void checkDrift(double threshold);
    double euclideanDistance(const std::vector<double>& a,
                            const std::vector<double>& b) const;

    void addLabel(const std::string& label);
    const std::unordered_map<std::string, size_t>& labels() const;

    // ── Методы статистического профилирования ────────────────────────────

    // Дисперсия по каждому признаку: Var_i = E[x_i^2] - (E[x_i])^2
    std::vector<double> featureVariance() const;

    // Минимальное и максимальное наблюдавшееся значение по каждому признаку
    const std::vector<double>& featureMin() const { return min_; }
    const std::vector<double>& featureMax() const { return max_; }

    // Построить полный статистический профиль кластера
    ClusterProfile buildProfile(bool is_potential) const;

    // Объяснение принадлежности: top_k признаков, отсортированных по убыванию
    // |x_i - c_i|. Наибольшее абсолютное отклонение = наибольший вклад
    // признака в евклидово расстояние до центроида (основа решения DenStream).
    // z_score в структуре FeatureContrib — справочная нормировка по std кластера.
    std::vector<FeatureContrib> explainPoint(const std::vector<double>& x,
                                             size_t top_k = 3) const;

private:
    std::vector<double> LS;           // линейная сумма (для вычисления центроида)
    std::vector<double> SS;           // сумма квадратов (для дисперсии)
    double w;                         // вес с учётом временного затухания
    double last_update;
    double birth_time;
    std::vector<double> last_centroid;
    std::unordered_map<std::string, size_t> label_counts_;

    std::vector<double> min_;         // минимум по каждому признаку
    std::vector<double> max_;         // максимум по каждому признаку
};

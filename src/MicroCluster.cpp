#include <algorithm>
#include <cmath>
#include <iostream>

#include "../include/MicroCluster.hpp"

MicroCluster::MicroCluster(const Point& p, int mc_id)
    : id(mc_id),
      drifted(false),
      LS(p.x),
      SS(p.x),
      w(1.0),
      last_update(p.timestamp),
      birth_time(p.timestamp),
      min_(p.x),
      max_(p.x)
{
    for (size_t i = 0; i < SS.size(); ++i)
        SS[i] *= SS[i];
}

void MicroCluster::addLabel(const std::string& label)
{
    ++label_counts_[label];
}

const std::unordered_map<std::string, size_t>&
MicroCluster::labels() const
{
    return label_counts_;
}

void MicroCluster::decay(double current_time, double lambda) {
    double dt = current_time - last_update;
    double factor = std::exp(-lambda * dt);
    w *= factor;
    last_update = current_time;
}

bool MicroCluster::tryMerge(const Point& p, double epsilon) {
    auto c = centroid();
    double dist = 0.0;
    for (size_t i = 0; i < c.size(); ++i) {
        double d = p.x[i] - c[i];
        dist += d * d;
    }
    dist = std::sqrt(dist);

    if (dist > radius(epsilon)) return false;

    for (size_t i = 0; i < LS.size(); ++i) {
        LS[i] += p.x[i];
        SS[i] += p.x[i] * p.x[i];
        if (p.x[i] < min_[i]) min_[i] = p.x[i];
        if (p.x[i] > max_[i]) max_[i] = p.x[i];
    }
    w += 1.0;
    last_update = p.timestamp;
    last_centroid = centroid();
    return true;
}

std::vector<double> MicroCluster::centroid() const {
    std::vector<double> c(LS.size());
    for (size_t i = 0; i < LS.size(); ++i)
        c[i] = LS[i] / w;
    return c;
}

double MicroCluster::weight() const {
    return w;
}

double MicroCluster::radius(double epsilon) const {
    double sum = 0.0;
    for (size_t i = 0; i < LS.size(); ++i) {
        double mean = LS[i] / w;
        double var  = SS[i] / w - mean;
        sum += (var * var);
    }
    double res = std::sqrt(sum);
    if (res > epsilon) {
        epsilon += 0.001;
        return epsilon;
    }
    return res;
}

bool MicroCluster::isCore(double mu, double beta) const {
    return w >= beta * mu;
}

bool MicroCluster::isAlive(double mu, double beta) const {
    return w >= beta * mu * 0.5;
}

double MicroCluster::persistenceScore() const {
    double lifetime = last_update- birth_time;
    return lifetime * w;
}

void MicroCluster::checkDrift(double threshold) {
    if (last_centroid.empty()) return;

    double dist = euclideanDistance(last_centroid, centroid());
    if (dist > threshold)
        drifted = true;
}

double MicroCluster::euclideanDistance(const std::vector<double>& a,
                                       const std::vector<double>& b) const {
    double sum = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        double d = a[i] - b[i];
        sum += d * d;
    }
    return std::sqrt(sum);
}

// ── Методы профилирования и объяснения ──────────────────────────────────────

// Дисперсия по каждому признаку: Var_i = SS_i/w - (LS_i/w)^2
std::vector<double> MicroCluster::featureVariance() const {
    std::vector<double> var(LS.size());
    for (size_t i = 0; i < LS.size(); ++i) {
        double m = LS[i] / w;
        var[i] = SS[i] / w - m * m;
        if (var[i] < 0.0) var[i] = 0.0;  // числовая погрешность
    }
    return var;
}

// Собрать полный статистический профиль кластера
ClusterProfile MicroCluster::buildProfile(bool is_potential) const {
    ClusterProfile prof;
    prof.id           = id;
    prof.is_potential = is_potential;
    prof.total_weight = w;
    prof.mean         = centroid();
    prof.feat_min     = min_;
    prof.feat_max     = max_;
    prof.feat_var     = featureVariance();

    std::string dom_lbl;
    size_t dom_cnt = 0, total_cnt = 0;
    for (const auto& [k, v] : label_counts_) {
        total_cnt += v;
        if (v > dom_cnt) { dom_cnt = v; dom_lbl = k; }
    }
    prof.dominant_label  = dom_lbl.empty() ? "Unknown" : dom_lbl;
    prof.dominant_purity = (total_cnt > 0)
                           ? static_cast<double>(dom_cnt) / total_cnt
                           : 0.0;
    return prof;
}

// Вычислить вклад каждого признака и вернуть top_k наиболее значимых.
// Значимость определяется z-score: насколько значение точки отличается от
// центроида в единицах стандартного отклонения кластера.
// Признаки с наибольшим z-score оказали наибольшее влияние на расстояние
// до центроида и тем самым — на решение алгоритма.
std::vector<FeatureContrib> MicroCluster::explainPoint(
    const std::vector<double>& x, size_t top_k) const
{
    auto c   = centroid();
    auto var = featureVariance();
    size_t n = std::min(x.size(), c.size());

    std::vector<FeatureContrib> contribs;
    contribs.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        double dev   = std::abs(x[i] - c[i]);
        double std_d = std::sqrt(var[i] > 0.0 ? var[i] : 1e-12);
        contribs.push_back({i, dev, dev / std_d, x[i] >= c[i]});
    }

    // Сортировать по убыванию абсолютного отклонения:
    // |x_i - c_i| определяет вклад признака в евклидово расстояние,
    // по которому DenStream принимает решение о принадлежности кластеру.
    std::sort(contribs.begin(), contribs.end(),
              [](const FeatureContrib& a, const FeatureContrib& b) {
                  return a.deviation > b.deviation;
              });

    if (top_k > 0 && top_k < contribs.size())
        contribs.resize(top_k);
    return contribs;
}

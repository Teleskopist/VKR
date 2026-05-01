#include "../include/DenStream.hpp"
#include <limits>
#include <cmath>

DenStream::DenStream(const DenStreamParams& p)
    : params(p) {}

AssignResult DenStream::process(const Point& p) {
    // 1. Попытка слить с существующим p-кластером
    int pid = mergeInto(p_clusters, p, true);
    if (pid >= 0)
        return {pid, true};

    // 2. Попытка слить с существующим o-кластером
    int oid = mergeInto(o_clusters, p, false);
    if (oid >= 0)
        return {oid, false};

    // 3. Создать новый o-кластер
    // ID o-кластеров стартуют с 1000, чтобы не пересекаться с ID p-кластеров (0, 1, 2, ...)
    int new_id = 1000 + next_o_id++;
    o_clusters.emplace_back(p, new_id);
    o_clusters.back().addLabel(p.label);
    cleanup(p.timestamp);
    return {new_id, false};
}

int DenStream::mergeInto(std::vector<MicroCluster>& clusters,
                         const Point& p, bool is_p)
{
    MicroCluster* best = nullptr;
    double best_dist = std::numeric_limits<double>::max();

    for (auto& mc : clusters) {
        mc.decay(p.timestamp, params.lambda);

        auto c = mc.centroid();
        double dist = 0.0;
        for (size_t i = 0; i < c.size(); ++i) {
            double d = p.x[i] - c[i];
            dist += d * d;
        }
        dist = std::sqrt(dist);

        if (dist < best_dist) {
            best_dist = dist;
            best = &mc;
        }
    }

    if (best && best_dist <= params.epsilon) {
        best->tryMerge(p, params.epsilon);
        best->addLabel(p.label);
        best->checkDrift(params.drift_threshold);

        // promotion: o → p
        if (!is_p && best->isCore(params.mu, params.beta)) {
            MicroCluster promoted = *best;
            promoted.id = next_p_id++;
            p_clusters.push_back(promoted);
            // удалим из o_clusters
            for (auto it = o_clusters.begin(); it != o_clusters.end(); ++it) {
                if (it->id == best->id) {
                    o_clusters.erase(it);
                    break;
                }
            }
            return promoted.id;
        }

        return best->id;
    }
    return -1;
}

const std::vector<MicroCluster>& DenStream::getPotentialClusters() const
{
    return p_clusters;
}

const std::vector<MicroCluster>& DenStream::getOutlierClusters() const
{
    return o_clusters;
}

void DenStream::cleanup(double current_time)
{
    // o-micro-clusters
    for (auto it = o_clusters.begin(); it != o_clusters.end();) {
        it->decay(current_time, params.lambda);

        if (it->isCore(params.mu, params.beta)) {
            MicroCluster promoted = *it;
            promoted.id = next_p_id++;
            p_clusters.push_back(promoted);
            it = o_clusters.erase(it);
        }
        else if (!it->isAlive(params.mu, params.beta)) {
            it = o_clusters.erase(it);
        }
        else {
            ++it;
        }
    }

    // p-micro-clusters
    for (auto it = p_clusters.begin(); it != p_clusters.end();) {
        it->decay(current_time, params.lambda);
        if (!it->isAlive(params.mu, params.beta))
            it = p_clusters.erase(it);
        else
            ++it;
    }
}

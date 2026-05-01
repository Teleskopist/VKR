#pragma once

struct DenStreamParams {
    // ── после нормализации пространство [0,1]^8, поэтому epsilon меньше ──
    double epsilon = 0.25;   // радиус микрокластера в нормализованном пространстве
    double lambda  = 0.00001; // скорость затухания (медленное «забывание»)
    double mu      = 8.0;    // минимальный вес для признания кластера плотным
    double beta    = 0.25;   // порог promotion: o→p при w >= beta*mu
    double drift_threshold        = 0.15; // порог дрейфа центроида
    double persistence_threshold  = 200.0; // долгоживущий o-кластер → подозрение на атаку
};

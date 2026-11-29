#pragma once

#include <cstddef>
#include <functional>
#include <memory>

namespace tailgate::base
{

// Fork-join worker pool for data-plane batches.
//
// With zero workers (the default for every target, and the only sensible value on single-core
// boards such as the C906 or MT7621) Run() executes the tasks inline: no threads exist, ordering is
// trivially preserved and there is no wake-up or fence cost on the packet path. A positive worker
// count starts the threads lazily on the first non-trivial batch.
class TaskPool final
{
public:
    using Task = std::function<void(std::size_t)>;

    explicit TaskPool(std::size_t workers);
    ~TaskPool();
    TaskPool(const TaskPool&) = delete;
    TaskPool& operator=(const TaskPool&) = delete;
    TaskPool(TaskPool&&) noexcept;
    TaskPool& operator=(TaskPool&&) noexcept;

    [[nodiscard]] std::size_t Workers() const noexcept;

    // Runs `task(index)` for every index in [0, count) and returns once all of them finished.
    // Tasks may execute concurrently and in any order; the caller keeps ownership of the results.
    void Run(std::size_t count, const Task& task);

private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace tailgate::base

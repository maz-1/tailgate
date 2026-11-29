#include <tailgate/base/TaskPool.h>

#include <condition_variable>
#include <cstdint>
#include <exception>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace tailgate::base
{

class TaskPool::Impl
{
public:
    explicit Impl(std::size_t workers) : WorkerCount(workers)
    {
        if (WorkerCount == 0)
        {
            return;
        }
        Threads.reserve(WorkerCount);
        for (std::size_t index = 0; index < WorkerCount; ++index)
        {
            Threads.emplace_back(
                [this]
                {
                    Worker();
                });
        }
    }

    ~Impl()
    {
        {
            std::lock_guard lock(Mutex);
            Stopping = true;
        }
        WorkAvailable.notify_all();
        for (std::thread& thread : Threads)
        {
            if (thread.joinable())
            {
                thread.join();
            }
        }
    }

    [[nodiscard]] std::size_t Workers() const noexcept
    {
        return WorkerCount;
    }

    void Run(std::size_t count, const Task& task)
    {
        if (count == 0)
        {
            return;
        }
        if (WorkerCount == 0 || count == 1)
        {
            for (std::size_t index = 0; index < count; ++index)
            {
                task(index);
            }
            return;
        }
        std::exception_ptr failure;
        {
            std::lock_guard lock(Mutex);
            Current = &task;
            Count = count;
            Next = 0;
            Busy = 0;
            Failure = nullptr;
            ++Generation;
        }
        WorkAvailable.notify_all();
        {
            std::unique_lock lock(Mutex);
            Finished.wait(lock,
                          [this]
                          {
                              return Next >= Count && Busy == 0;
                          });
            Current = nullptr;
            Count = 0;
            Next = 0;
            failure = Failure;
            Failure = nullptr;
        }
        if (failure)
        {
            std::rethrow_exception(failure);
        }
    }

private:
    void Worker()
    {
        std::uint64_t seen = 0;
        std::unique_lock lock(Mutex);
        while (true)
        {
            WorkAvailable.wait(lock,
                               [this, &seen]
                               {
                                   return Stopping || Generation != seen;
                               });
            if (Stopping)
            {
                return;
            }
            seen = Generation;
            while (Next < Count)
            {
                const std::size_t index = Next++;
                const Task* const task = Current;
                ++Busy;
                lock.unlock();
                try
                {
                    (*task)(index);
                }
                catch (...)
                {
                    lock.lock();
                    if (!Failure)
                    {
                        Failure = std::current_exception();
                    }
                    // Abandon the indices that have not been claimed yet.
                    Next = Count;
                    --Busy;
                    if (Busy == 0)
                    {
                        Finished.notify_all();
                    }
                    break;
                }
                lock.lock();
                --Busy;
                if (Next >= Count && Busy == 0)
                {
                    Finished.notify_all();
                }
            }
        }
    }

    std::size_t WorkerCount = 0;
    std::vector<std::thread> Threads;
    std::mutex Mutex;
    std::condition_variable WorkAvailable;
    std::condition_variable Finished;
    const Task* Current = nullptr;
    std::size_t Count = 0;
    std::size_t Next = 0;
    std::size_t Busy = 0;
    std::uint64_t Generation = 0;
    std::exception_ptr Failure;
    bool Stopping = false;
};

TaskPool::TaskPool(std::size_t workers) : m_impl(std::make_unique<Impl>(workers))
{
}

TaskPool::~TaskPool() = default;
TaskPool::TaskPool(TaskPool&&) noexcept = default;
TaskPool& TaskPool::operator=(TaskPool&&) noexcept = default;

std::size_t TaskPool::Workers() const noexcept
{
    return m_impl->Workers();
}

void TaskPool::Run(std::size_t count, const Task& task)
{
    m_impl->Run(count, task);
}

} // namespace tailgate::base
